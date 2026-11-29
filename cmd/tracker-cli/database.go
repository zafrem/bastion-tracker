package main

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/zafrem/bastion-tracker/internal/alerts"
	"github.com/zafrem/bastion-tracker/internal/anomaly"
	"github.com/zafrem/bastion-tracker/internal/config"
	"github.com/zafrem/bastion-tracker/internal/events"
	"github.com/zafrem/bastion-tracker/internal/honeytoken"
	"github.com/zafrem/bastion-tracker/internal/incidents"
	"github.com/zafrem/bastion-tracker/internal/models"
	"github.com/zafrem/bastion-tracker/internal/persist"
	"github.com/zafrem/bastion-tracker/internal/processor"
	"github.com/zafrem/bastion-tracker/internal/store"
	"github.com/zafrem/bastion-tracker/internal/users"
)

const (
	// databaseFlushTimeout is how long shutdown waits for queued changes to be saved.
	databaseFlushTimeout = 10 * time.Second
	// maintenanceInterval is how often old records are deleted and a due backup is made.
	maintenanceInterval = time.Hour
)

// persisted is the state that survives a restart when a database is configured.
type persisted struct {
	store     *store.Store
	proc      *processor.Processor
	alerts    *alerts.Manager
	incidents *incidents.Manager
	tokens    *honeytoken.Manager
	users     *users.Manager
	anomaly   *anomaly.Detector // nil when disabled
}

// startDatabase puts back what earlier runs saved and from then on saves every change. It must be called before
// events arrive and before anything else observes the store. It returns nil when no database is configured, and
// an error, so that Tracker does not run without saving, when a configured one cannot be used.
func startDatabase(ctx context.Context, cfg config.StorageConfig, p persisted) (*persist.DB, error) {
	if cfg.SQLitePath == "" {
		if cfg.BackupDir != "" {
			return nil, errors.New("storage.backup_dir needs storage.sqlite_path")
		}
		return nil, nil
	}
	started := time.Now()
	db, err := persist.Open(ctx, persist.Options{
		Path:            cfg.SQLitePath,
		BackupDir:       cfg.BackupDir,
		Retention:       retention(cfg.RetentionDays),
		RecordRetention: retention(cfg.RecordRetentionDays),
	})
	if err != nil {
		return nil, err
	}
	loaded, err := db.Load(ctx, restorer{p})
	if err != nil {
		return nil, errors.Join(err, db.Close(ctx))
	}
	p.store.FinishRestore()
	p.alerts.Resume(loaded.LastAlert)
	p.incidents.Resume(loaded.LastIncident)
	p.tokens.Resume(loaded.LastToken)

	p.store.AddObserver(db.Record)
	p.users.SetObserver(func(name string, saved *users.Saved) {
		if saved == nil {
			db.Record(persist.KindUserDeleted, time.Now(), name)
			return
		}
		db.Record(persist.KindUser, time.Now(), *saved)
	})
	db.Start()

	// #nosec G706 -- an operator-configured path, quoted, and counts
	log.Printf("[database] %q: restored %d events, %d alerts, %d incidents, %d logins in %s", cfg.SQLitePath,
		loaded.Events, loaded.Alerts, loaded.Incidents, loaded.Logins, time.Since(started).Round(time.Millisecond))
	if loaded.Skipped > 0 {
		log.Printf("[database] %d saved records could not be read and were left out", loaded.Skipped) // #nosec G706 -- a count
	}
	return db, nil
}

// restorer puts saved records back. Nothing is alerted, notified or broadcast again.
type restorer struct{ p persisted }

func (r restorer) Token(id string, token *models.HoneyToken) {
	if token == nil {
		r.p.store.DeleteToken(id) // a default token that was deleted stays deleted
		return
	}
	r.p.store.AddToken(token)
}

func (r restorer) Trigger(tr models.HoneyTokenTrigger) { r.p.store.RestoreTrigger(tr) }

// Event also rebuilds what the detection rules remember, so that a restart does not reset their counts.
func (r restorer) Event(ev models.BastionEvent, received time.Time) {
	r.p.proc.Restore(ev, received)
	if events.IsOwnReport(ev.Module, ev.EventType) {
		return
	}
	if bm := r.p.proc.BypassMonitor(); bm != nil {
		bm.Replay(ev)
	}
	if r.p.anomaly != nil {
		r.p.anomaly.Replay(ev)
	}
}

func (r restorer) Alert(a models.Alert)             { r.p.store.AddAlert(&a) }
func (r restorer) Incident(i models.Incident)       { r.p.store.AddIncident(&i) }
func (r restorer) Login(l models.LoginAuditEvent)   { r.p.store.RecordLogin(l) }
func (r restorer) User(name string, u *users.Saved) { r.p.users.Restore(name, u) }

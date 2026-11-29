package persist

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/zafrem/bastion-tracker/internal/models"
	"github.com/zafrem/bastion-tracker/internal/users"
)

// maxEventsRestored bounds how long a start can take: only the latest events are read back.
const maxEventsRestored = 500_000

// Target receives the saved records. A nil token or user means it was deleted at run time.
type Target interface {
	Token(id string, token *models.HoneyToken)
	Trigger(models.HoneyTokenTrigger)
	Event(ev models.BastionEvent, received time.Time)
	Alert(models.Alert)
	Incident(models.Incident)
	Login(models.LoginAuditEvent)
	User(name string, user *users.Saved)
}

// Loaded says what was read back.
type Loaded struct {
	Events, Alerts, Incidents, Tokens, Triggers, Logins, Users int
	Skipped                                                    int // rows that could not be decoded
	// The highest ID numbers ever given out, so that numbering can continue.
	LastAlert, LastIncident, LastToken int64
}

// Load reads the saved records into the target: tokens before their triggers, events in order of arrival. Events
// older than the retention period are left out.
func (d *DB) Load(ctx context.Context, to Target) (Loaded, error) {
	var out Loaded
	steps := []func() error{
		func() error {
			return d.loadRecords(ctx, "token", &out, func(id string, data []byte) bool {
				if data == nil {
					to.Token(id, nil)
					return true
				}
				var v models.HoneyToken
				if json.Unmarshal(data, &v) != nil {
					return false
				}
				to.Token(id, &v)
				out.Tokens++
				return true
			})
		},
		func() error {
			return loadHistory(ctx, d, &out, "SELECT data FROM history WHERE kind = 'trigger' ORDER BY seq",
				func(v models.HoneyTokenTrigger) { to.Trigger(v); out.Triggers++ })
		},
		func() error { return d.loadEvents(ctx, to, &out) },
		func() error {
			return d.loadRecords(ctx, "alert", &out, func(_ string, data []byte) bool {
				var v models.Alert
				if json.Unmarshal(data, &v) != nil {
					return false
				}
				to.Alert(v)
				out.Alerts++
				return true
			})
		},
		func() error {
			return d.loadRecords(ctx, "incident", &out, func(_ string, data []byte) bool {
				var v models.Incident
				if json.Unmarshal(data, &v) != nil {
					return false
				}
				to.Incident(v)
				out.Incidents++
				return true
			})
		},
		func() error {
			return loadHistory(ctx, d, &out,
				"SELECT data FROM (SELECT seq, data FROM history WHERE kind = 'login' ORDER BY seq DESC LIMIT 10000) ORDER BY seq",
				func(v models.LoginAuditEvent) { to.Login(v); out.Logins++ })
		},
		func() error {
			return d.loadRecords(ctx, KindUser, &out, func(name string, data []byte) bool {
				if data == nil {
					to.User(name, nil)
					return true
				}
				var v users.Saved
				if json.Unmarshal(data, &v) != nil {
					return false
				}
				to.User(name, &v)
				out.Users++
				return true
			})
		},
		func() error {
			for key, into := range map[string]*int64{"seq:alert": &out.LastAlert, "seq:incident": &out.LastIncident, "seq:token": &out.LastToken} {
				err := d.sql.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = ?", key).Scan(into)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
			}
			return nil
		},
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return out, err
		}
	}
	return out, nil
}

// loadRecords calls apply for each record of a kind, oldest first; data is nil for a deleted one.
func (d *DB) loadRecords(ctx context.Context, kind string, out *Loaded, apply func(id string, data []byte) bool) error {
	return d.each(ctx, func(rows *sql.Rows) error {
		var id string
		var deleted bool
		var data []byte
		if err := rows.Scan(&id, &deleted, &data); err != nil {
			return err
		}
		if deleted {
			data = nil
		}
		if !apply(id, data) {
			out.Skipped++
		}
		return nil
	}, "SELECT id, deleted, data FROM records WHERE kind = ? ORDER BY seq", kind)
}

func loadHistory[T any](ctx context.Context, d *DB, out *Loaded, query string, apply func(T)) error {
	return d.each(ctx, func(rows *sql.Rows) error {
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return err
		}
		var v T
		if json.Unmarshal(data, &v) != nil {
			out.Skipped++
			return nil
		}
		apply(v)
		return nil
	}, query)
}

func (d *DB) loadEvents(ctx context.Context, to Target, out *Loaded) error {
	var first int64
	err := d.sql.QueryRowContext(ctx, "SELECT seq FROM events ORDER BY seq DESC LIMIT 1 OFFSET ?", maxEventsRestored-1).Scan(&first)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var cutoff int64
	if d.opts.Retention > 0 {
		cutoff = time.Now().Add(-d.opts.Retention).UnixNano()
	}
	return d.each(ctx, func(rows *sql.Rows) error {
		var received, at int64
		var payload []byte
		if err := rows.Scan(&received, &at, &payload); err != nil {
			return err
		}
		var ev models.BastionEvent
		if json.Unmarshal(payload, &ev) != nil {
			out.Skipped++
			return nil
		}
		// The time inside the payload loses precision when decoded; the audit signature needs it exactly.
		ev.Timestamp = time.Unix(0, at)
		to.Event(ev, time.Unix(0, received))
		out.Events++
		return nil
	}, "SELECT received_ns, time_ns, payload FROM events WHERE seq >= ? AND received_ns >= ? ORDER BY seq", first, cutoff)
}

func (d *DB) each(ctx context.Context, row func(*sql.Rows) error, query string, args ...any) error {
	rows, err := d.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := row(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

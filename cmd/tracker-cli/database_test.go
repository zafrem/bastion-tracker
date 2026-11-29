package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zafrem/bastion-tracker/internal/config"
	"github.com/zafrem/bastion-tracker/internal/models"
	"github.com/zafrem/bastion-tracker/internal/persist"
	"github.com/zafrem/bastion-tracker/internal/users"
)

// run is one run of Tracker with a database, without its servers.
type run struct {
	persisted
	db *persist.DB
}

func startRun(t *testing.T, cfg *config.Config) run {
	t.Helper()
	s, _, proc, _, al, inc, ht, _, _, det := buildComponents(cfg)
	p := persisted{store: s, proc: proc, alerts: al, incidents: inc, tokens: ht, users: users.New(cfg.Auth.Users), anomaly: det}
	db, err := startDatabase(context.Background(), cfg.Storage, p)
	if err != nil {
		t.Fatal(err)
	}
	return run{persisted: p, db: db}
}

func (r run) stop(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := r.db.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.Defaults()
	cfg.Storage.SQLitePath = filepath.Join(t.TempDir(), "tracker.db")
	cfg.Alerting.Rules = []config.AlertRule{{Name: "injection", Condition: "sentinel.injection_blocked", Severity: "critical"}}
	cfg.Anomaly = config.AnomalyConfig{Enabled: true, RepeatedBlockCount: 3, RepeatedBlockWindow: "5m"}
	cfg.Auth.Users = []config.UserConfig{
		{Name: "admin", Password: "admin-password", Role: "admin"},
		{Name: "intern", Password: "intern-password", Role: "viewer"},
		{Name: "second", Password: "second-password", Role: "viewer"},
	}
	return cfg
}

func blocked(id string) models.BastionEvent {
	return models.BastionEvent{EventID: id, Module: "sentinel", EventType: "injection_blocked", Severity: "critical",
		Status: "blocked", TenantID: "t1", UserID: "u1", TraceID: "tr-" + id, Timestamp: time.Now()}
}

func TestDatabase_ARestartKeepsEverything(t *testing.T) {
	cfg := testConfig(t)
	first := startRun(t, cfg)

	first.proc.Process(blocked("e1"))
	first.proc.Process(blocked("e2"))
	first.proc.Process(models.BastionEvent{EventID: "e3", Module: "vault", EventType: "chunk_retrieved", Severity: "info",
		Status: "passed", TenantID: "t1", TraceID: "tr-e1", Timestamp: time.Now(),
		Data: map[string]any{"chunk_id": "c1", "document_id": "d1", "rank": float64(1)}})
	tokens := first.tokens.List()
	slices.SortFunc(tokens, func(a, b models.HoneyToken) int { return strings.Compare(a.TokenID, b.TokenID) })
	triggered, deleted := tokens[0].TokenID, tokens[1].TokenID
	first.proc.Process(models.BastionEvent{EventID: "e4", Module: "vault", EventType: "honey_token_accessed", Severity: "critical",
		Status: "blocked", TenantID: "t1", Timestamp: time.Now(), Data: map[string]any{"honey_token_id": triggered}})
	first.tokens.Delete(deleted)
	created := first.tokens.Create("mine", "", "here", models.HoneyTokenEmail)

	alerts := first.store.ListAlerts("")
	if len(alerts) < 2 {
		t.Fatalf("only %d alerts to restore", len(alerts))
	}
	first.store.AcknowledgeAlert(alerts[0].AlertID)
	incidents := first.store.ListIncidents("")
	if len(incidents) == 0 {
		t.Fatal("no incident to restore")
	}
	first.store.RecordLogin(models.LoginAuditEvent{Timestamp: time.Now(), Username: "admin", Success: true})
	if err := first.users.Delete("intern"); err != nil {
		t.Fatal(err)
	}
	if err := first.users.SetPassword("admin", "a-new-password"); err != nil {
		t.Fatal(err)
	}
	if _, err := first.users.UpdateRole("second", "operator"); err != nil {
		t.Fatal(err)
	}
	// Changes that fail are not saved.
	if err := first.users.Delete("later"); err == nil {
		t.Fatal("deleted a user that does not exist")
	}

	// Taken after the last change that can alter them.
	alerts = first.store.ListAlerts("")
	incidents = first.store.ListIncidents("")
	events := first.store.RecentEvents(models.QueryRequest{}, 100)
	trace, ok := first.store.GetTrace("tr-e1")
	if !ok {
		t.Fatal("no trace")
	}
	lineage, _ := first.store.GetLineageSources("tr-e1")
	wantTokens := first.tokens.List()
	first.stop(t)

	cfg.Auth.Users = append(cfg.Auth.Users, config.UserConfig{Name: "later", Password: "later-password", Role: "viewer"})
	second := startRun(t, cfg)
	defer second.stop(t)

	same := func(what string, got, want any) {
		t.Helper()
		if g, w := asJSON(t, got), asJSON(t, want); g != w {
			t.Errorf("%s after the restart:\n got %s\nwant %s", what, g, w)
		}
	}
	same("events", second.store.RecentEvents(models.QueryRequest{}, 100), events)
	same("alerts", second.store.ListAlerts(""), alerts) // restoring raises none again
	same("incidents", second.store.ListIncidents(""), incidents)
	gotTrace, ok := second.store.GetTrace("tr-e1")
	if !ok || len(gotTrace.Spans) != len(trace.Spans) {
		t.Errorf("trace = %+v, want %+v", gotTrace, trace)
	}
	gotLineage, _ := second.store.GetLineageSources("tr-e1")
	if len(lineage) != 1 {
		t.Errorf("lineage before the restart = %+v", lineage)
	}
	same("lineage", gotLineage, lineage)
	byID := func(l []models.HoneyToken) map[string]int {
		m := map[string]int{}
		for _, tok := range l {
			m[tok.TokenID] = tok.TriggerCount
		}
		return m
	}
	same("tokens", byID(second.tokens.List()), byID(wantTokens))
	if got := second.tokens.Triggers(triggered); len(got) != 1 || got[0].EventID != "e4" {
		t.Errorf("triggers = %+v", got)
	}
	if logins := second.store.RecentLogins(10); len(logins) != 1 {
		t.Errorf("logins = %+v", logins)
	}

	// Users: run-time changes win over the configuration; the rest follows it.
	if _, ok := second.users.Verify("intern", "intern-password"); ok {
		t.Error("a deleted user came back")
	}
	if _, ok := second.users.Verify("admin", "admin-password"); ok {
		t.Error("the replaced password works again")
	}
	if _, ok := second.users.Verify("admin", "a-new-password"); !ok {
		t.Error("the new password does not work")
	}
	if role, ok := second.users.Verify("second", "second-password"); !ok || role != "operator" {
		t.Errorf("second = %q, %v", role, ok)
	}
	if _, ok := second.users.Verify("later", "later-password"); !ok {
		t.Error("a user added to the configuration is missing")
	}

	// Nothing restored counts as received or lost since this start.
	if st := second.store.Stats(); st.EventsWritten != 0 || st.Events != len(events) || st.TriggersEvicted != 0 {
		t.Errorf("stats = %+v", st)
	}

	// IDs continue, and the rules remember: the third block by this user is the one that is reported.
	next := second.tokens.Create("another", "", "there", models.HoneyTokenEmail)
	if next.TokenID <= created.TokenID {
		t.Errorf("token %s was numbered after %s", next.TokenID, created.TokenID)
	}
	if n := len(second.anomaly.Recent()); n != 0 {
		t.Errorf("restoring reported %d anomalies", n)
	}
	second.proc.Process(blocked("e5"))
	if got := second.anomaly.Recent(); len(got) != 1 || got[0].Pattern != "repeated_block" {
		t.Errorf("anomalies after one more block = %+v", got)
	}
	ids := map[string]bool{}
	for _, a := range second.store.ListAlerts("") {
		if ids[a.AlertID] {
			t.Errorf("alert ID %s given out twice", a.AlertID)
		}
		ids[a.AlertID] = true
	}
	if len(ids) <= len(alerts) {
		t.Errorf("the new block raised no new alert: %d alerts, had %d", len(ids), len(alerts))
	}
}

func TestDatabase_RestoringSavesNothingAgain(t *testing.T) {
	cfg := testConfig(t)
	first := startRun(t, cfg)
	first.proc.Process(blocked("e1"))
	first.stop(t)

	second := startRun(t, cfg)
	defer second.stop(t)
	if st := second.db.Stats(); st.Saved != 0 || st.Pending != 0 {
		t.Errorf("stats after a restart = %+v", st)
	}
}

func TestDatabase_OffUnlessConfigured_AndNeverSilentlyOff(t *testing.T) {
	db, err := startDatabase(context.Background(), config.Defaults().Storage, persisted{})
	if db != nil || err != nil {
		t.Errorf("without a path: %v, %v", db, err)
	}
	for name, cfg := range map[string]config.StorageConfig{
		"backups without a database": {BackupDir: t.TempDir()},
		"a path that cannot be used": {SQLitePath: t.TempDir()},
	} {
		if _, err := startDatabase(context.Background(), cfg, persisted{}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

package persist

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zafrem/bastion-tracker/internal/audit"
	"github.com/zafrem/bastion-tracker/internal/models"
	"github.com/zafrem/bastion-tracker/internal/users"
)

// memory is a Target that keeps what it is given, in order.
type memory struct {
	tokens    map[string]*models.HoneyToken
	triggers  []models.HoneyTokenTrigger
	events    []models.BastionEvent
	received  []time.Time
	alerts    []models.Alert
	incidents []models.Incident
	logins    []models.LoginAuditEvent
	users     map[string]*users.Saved
}

func (m *memory) Token(id string, t *models.HoneyToken) { m.tokens[id] = t }
func (m *memory) Trigger(t models.HoneyTokenTrigger)    { m.triggers = append(m.triggers, t) }
func (m *memory) Alert(a models.Alert)                  { m.alerts = append(m.alerts, a) }
func (m *memory) Incident(i models.Incident)            { m.incidents = append(m.incidents, i) }
func (m *memory) Login(l models.LoginAuditEvent)        { m.logins = append(m.logins, l) }
func (m *memory) User(name string, u *users.Saved)      { m.users[name] = u }
func (m *memory) Event(e models.BastionEvent, r time.Time) {
	m.events, m.received = append(m.events, e), append(m.received, r)
}

func options(t *testing.T) Options {
	t.Helper()
	return Options{Path: filepath.Join(t.TempDir(), "data", "tracker.db"), FlushEvery: time.Millisecond,
		RetryMin: time.Millisecond, RetryMax: 5 * time.Millisecond}
}

func openDB(t *testing.T, o Options) *DB {
	t.Helper()
	d, err := Open(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func closeDB(t *testing.T, d *DB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := d.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

func load(t *testing.T, d *DB) (*memory, Loaded) {
	t.Helper()
	m := &memory{tokens: map[string]*models.HoneyToken{}, users: map[string]*users.Saved{}}
	l, err := d.Load(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	return m, l
}

// reload closes the database, which saves what is queued, and reads a fresh one.
func reload(t *testing.T, d *DB, o Options) (*memory, Loaded) {
	t.Helper()
	closeDB(t, d)
	again := openDB(t, o)
	defer closeDB(t, again)
	return load(t, again)
}

func count(t *testing.T, d *DB, table string) int {
	t.Helper()
	var n int
	if err := d.sql.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func event(i int) models.BastionEvent {
	return models.BastionEvent{EventID: fmt.Sprintf("e%d", i), Module: "sentinel", EventType: "input_validated",
		Severity: "info", Status: "passed", TenantID: "t1", TraceID: "tr1",
		// Nanoseconds that a float64 cannot hold exactly.
		Timestamp: time.Unix(0, time.Now().UnixNano()/1000*1000+int64(i)*7+1)}
}

func TestRecordsSurviveReopening(t *testing.T) {
	o := options(t)
	d := openDB(t, o)
	d.Start()

	signer := audit.New("a-signing-secret-of-at-least-32-bytes")
	var sent []models.BastionEvent
	for i := range 50 {
		ev := event(i)
		signer.Sign(&ev)
		ev.Data = map[string]any{"chunk_id": "c1", "score": 0.5}
		sent = append(sent, ev)
		d.Record("event", ev.Timestamp, ev)
	}
	d.Record("event", sent[0].Timestamp, sent[0]) // delivered twice, saved once
	now := time.Now()
	d.Record("alert", now, models.Alert{AlertID: "ALT-0002", Status: models.AlertFiring, Severity: "warning"})
	d.Record("alert", now, models.Alert{AlertID: "ALT-0003", Status: models.AlertFiring})
	d.Record("alert", now, models.Alert{AlertID: "ALT-0002", Status: models.AlertResolved, Severity: "warning"})
	d.Record("incident", now, models.Incident{IncidentID: "INC-0007", Status: models.IncidentOpen, Notes: "n"})
	d.Record("token", now, models.HoneyToken{TokenID: "HT-0004", Name: "decoy", TriggerCount: 1})
	d.Record("trigger", now, models.HoneyTokenTrigger{TriggerID: "g1", TokenID: "HT-0004"})
	d.Record("token", now, models.HoneyToken{TokenID: "HT-0009"})
	d.Record("token_deleted", now, "HT-0009")
	d.Record("login", now, models.LoginAuditEvent{Timestamp: now, Username: "ops", Success: true})
	d.Record(KindUser, now, users.Saved{Name: "ops", Role: "admin", Hash: "$2a$x"})
	d.Record(KindUserDeleted, now, "intern")

	m, l := reload(t, d, o)
	if len(m.events) != len(sent) || l.Events != len(sent) {
		t.Fatalf("restored %d events, want %d", len(m.events), len(sent))
	}
	for i, ev := range m.events {
		if ev.EventID != sent[i].EventID || !ev.Timestamp.Equal(sent[i].Timestamp) {
			t.Fatalf("event %d = %s at %d, want %s at %d", i, ev.EventID, ev.Timestamp.UnixNano(), sent[i].EventID, sent[i].Timestamp.UnixNano())
		}
		if !signer.Verify(ev) {
			t.Fatalf("event %d no longer verifies", i)
		}
		if m.received[i].Before(now.Add(-time.Minute)) || ev.Data["chunk_id"] != "c1" {
			t.Fatalf("event %d: received %v, data %v", i, m.received[i], ev.Data)
		}
	}
	if len(m.alerts) != 2 || m.alerts[0].AlertID != "ALT-0002" || m.alerts[0].Status != models.AlertResolved || m.alerts[1].AlertID != "ALT-0003" {
		t.Errorf("alerts, in order of creation with their latest state: %+v", m.alerts)
	}
	if len(m.incidents) != 1 || m.incidents[0].Notes != "n" {
		t.Errorf("incidents: %+v", m.incidents)
	}
	if tok := m.tokens["HT-0004"]; tok == nil || tok.TriggerCount != 1 {
		t.Errorf("token: %+v", tok)
	}
	if tok, ok := m.tokens["HT-0009"]; !ok || tok != nil {
		t.Errorf("deleted token: %+v, %v", tok, ok)
	}
	if len(m.triggers) != 1 || len(m.logins) != 1 || m.logins[0].Username != "ops" {
		t.Errorf("triggers %+v, logins %+v", m.triggers, m.logins)
	}
	if u := m.users["ops"]; u == nil || u.Hash != "$2a$x" {
		t.Errorf("user: %+v", u)
	}
	if u, ok := m.users["intern"]; !ok || u != nil {
		t.Errorf("deleted user: %+v, %v", u, ok)
	}
	if l.LastAlert != 3 || l.LastIncident != 7 || l.LastToken != 9 || l.Skipped != 0 {
		t.Errorf("loaded = %+v", l)
	}
}

func TestUnreadableRowsAreSkipped(t *testing.T) {
	o := options(t)
	d := openDB(t, o)
	if _, err := d.sql.Exec("INSERT INTO records (kind, id, updated_ns, data) VALUES ('alert', 'ALT-1', 1, 'not json')"); err != nil {
		t.Fatal(err)
	}
	d.Record("alert", time.Now(), models.Alert{AlertID: "ALT-2"})
	m, l := reload(t, d, o)
	if len(m.alerts) != 1 || l.Skipped != 1 {
		t.Errorf("alerts %d, skipped %d", len(m.alerts), l.Skipped)
	}
}

func TestFilesAreReadableOnlyByTheOwner(t *testing.T) {
	o := options(t)
	o.BackupDir = filepath.Join(t.TempDir(), "backups")
	d := openDB(t, o)
	defer closeDB(t, d)
	d.Start()
	d.Record("event", time.Now(), event(1))
	waitFor(t, "the event", func() bool { return d.Stats().Saved == 1 })
	backup, err := d.Backup(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{o.Path, o.Path + "-wal", backup} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s has permissions %o", p, info.Mode().Perm())
		}
	}
	var mode string
	var vacuum int
	if err := d.sql.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if err := d.sql.QueryRow("PRAGMA auto_vacuum").Scan(&vacuum); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" || vacuum != 2 {
		t.Errorf("journal_mode %s, auto_vacuum %d", mode, vacuum)
	}
}

func TestOnlyOneTrackerUsesAFile(t *testing.T) {
	o := options(t)
	d := openDB(t, o)
	defer closeDB(t, d)
	second, err := Open(context.Background(), o)
	if err == nil {
		closeDB(t, second)
		t.Fatal("a second Tracker opened the same file")
	}
	if !strings.Contains(err.Error(), "another Tracker") {
		t.Errorf("error = %v", err)
	}
}

func TestOpen_RefusesWhatItCannotUse(t *testing.T) {
	o := options(t)
	closeDB(t, openDB(t, o))
	d := openDB(t, o)
	if _, err := d.sql.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	closeDB(t, d)
	if _, err := Open(context.Background(), o); err == nil || !strings.Contains(err.Error(), "newer Tracker") {
		t.Errorf("newer schema: %v", err)
	}

	notADB := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(notADB, []byte(strings.Repeat("not a database ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{notADB, t.TempDir(), "", "x?mode=memory"} {
		if d, err := Open(context.Background(), Options{Path: path}); err == nil {
			closeDB(t, d)
			t.Errorf("opened %q", path)
		}
	}
}

func TestUpgrade_CopiesTheDatabaseFirst(t *testing.T) {
	o := options(t)
	d := openDB(t, o)
	d.Record("alert", time.Now(), models.Alert{AlertID: "ALT-1"})
	closeDB(t, d)

	released := migrations
	defer func() { migrations = released }()
	migrations = append(released[:len(released):len(released)], "ALTER TABLE records ADD COLUMN extra TEXT")

	d = openDB(t, o)
	m, _ := load(t, d)
	closeDB(t, d)
	if len(m.alerts) != 1 {
		t.Errorf("the upgrade lost data: %+v", m.alerts)
	}
	copyPath := o.Path + ".before-v2"
	migrations = released
	old := openDB(t, Options{Path: copyPath}) // the copy has the earlier schema, with the data
	defer closeDB(t, old)
	if m, _ := load(t, old); len(m.alerts) != 1 {
		t.Errorf("the copy holds %+v", m.alerts)
	}

	// A failed upgrade changes nothing.
	migrations = append(released[:len(released):len(released)], "CREATE TABLE half (a); nonsense")
	o2 := options(t)
	migrations = released
	closeDB(t, openDB(t, o2))
	migrations = append(released[:len(released):len(released)], "CREATE TABLE half (a); nonsense")
	if _, err := Open(context.Background(), o2); err == nil {
		t.Fatal("a broken upgrade succeeded")
	}
	migrations = released
	again := openDB(t, o2)
	defer closeDB(t, again)
	if _, err := again.sql.Exec("SELECT * FROM half"); err == nil {
		t.Error("half of a failed upgrade was kept")
	}
}

func TestWritesAreRetriedUntilTheyWork(t *testing.T) {
	o := options(t)
	d := openDB(t, o)
	if _, err := d.sql.Exec("PRAGMA query_only = ON"); err != nil {
		t.Fatal(err)
	}
	d.Start()
	now := time.Now()
	d.Record("event", now, event(1))
	d.Record("alert", now, models.Alert{AlertID: "ALT-1", Status: models.AlertFiring})
	waitFor(t, "failures", func() bool { return d.Stats().Failures >= 3 })
	d.Record("alert", now, models.Alert{AlertID: "ALT-1", Status: models.AlertResolved})
	if st := d.Stats(); d.Healthy() || st.Saved != 0 || st.Dropped != 0 {
		t.Errorf("while failing: healthy %v, %+v", d.Healthy(), st)
	}
	if _, err := d.sql.Exec("PRAGMA query_only = OFF"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the queue to empty", func() bool { return d.Stats().Pending == 0 })
	if !d.Healthy() {
		t.Error("not healthy after writing again")
	}
	m, _ := reload(t, d, o)
	if len(m.events) != 1 || len(m.alerts) != 1 || m.alerts[0].Status != models.AlertResolved {
		t.Errorf("events %d, alerts %+v", len(m.events), m.alerts)
	}
}

func TestQueueIsBounded_AndKeepsRoomForRecords(t *testing.T) {
	o := options(t)
	o.MaxPending = 10
	d := openDB(t, o) // not started: nothing is written
	for i := range 30 {
		d.Record("event", time.Now(), event(i))
	}
	for i := range 30 {
		d.Record("alert", time.Now(), models.Alert{AlertID: fmt.Sprintf("ALT-%d", i)})
	}
	// A change to a record already queued takes no room.
	d.Record("alert", time.Now(), models.Alert{AlertID: "ALT-0", Status: models.AlertResolved})
	if st := d.Stats(); st.Pending != 20 || st.Dropped != 40 {
		t.Errorf("stats = %+v, want 20 waiting and 40 dropped", st)
	}
	d.Record("nonsense", time.Now(), 42)
	m, _ := reload(t, d, o)
	if len(m.events) != 10 || len(m.alerts) != 10 || m.alerts[0].Status != models.AlertResolved {
		t.Errorf("events %d, alerts %d", len(m.events), len(m.alerts))
	}
}

func TestQueueIsBoundedByBytes(t *testing.T) {
	o := options(t)
	o.MaxPendingBytes = 4096
	d := openDB(t, o)
	defer closeDB(t, d)
	for i := range 10 {
		ev := event(i)
		ev.Data = map[string]any{"text": strings.Repeat("x", 1000)}
		d.Record("event", ev.Timestamp, ev)
	}
	if st := d.Stats(); st.Pending == 0 || st.Pending > 4 || st.Dropped < 6 {
		t.Errorf("stats = %+v", st)
	}
}

func TestClose_GivesUpAndSaysWhatWasLost(t *testing.T) {
	o := options(t)
	o.RetryMin, o.RetryMax = time.Hour, time.Hour
	d := openDB(t, o)
	if _, err := d.sql.Exec("PRAGMA query_only = ON"); err != nil {
		t.Fatal(err)
	}
	d.Start()
	d.Record("event", time.Now(), event(1))
	waitFor(t, "a failure", func() bool { return d.Stats().Failures > 0 })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := d.Close(ctx)
	if err == nil || !strings.Contains(err.Error(), "1 changes were not saved") {
		t.Errorf("Close = %v", err)
	}
	if err := d.Close(ctx); err != nil {
		t.Errorf("second Close = %v", err)
	}
	d.Record("event", time.Now(), event(2)) // after Close: counted, not queued
	if st := d.Stats(); st.Dropped != 2 {
		t.Errorf("dropped = %d, want 2", st.Dropped)
	}
}

func TestPrune_KeepsWhatIsRecentOrUnresolved(t *testing.T) {
	o := options(t)
	o.Retention, o.RecordRetention = 24*time.Hour, 72*time.Hour
	d := openDB(t, o)
	d.Start()
	now := time.Now()
	const n = pruneBatch + 10
	for i := range n {
		d.Record("event", now, event(i))
	}
	d.Record("alert", now, models.Alert{AlertID: "ALT-1", Status: models.AlertResolved})
	d.Record("alert", now, models.Alert{AlertID: "ALT-2", Status: models.AlertFiring})
	d.Record("incident", now, models.Incident{IncidentID: "INC-1", Status: models.IncidentResolved})
	d.Record("incident", now, models.Incident{IncidentID: "INC-2", Status: models.IncidentOpen})
	d.Record("token", now, models.HoneyToken{TokenID: "HT-1"})
	d.Record(KindUser, now, users.Saved{Name: "ops"})
	d.Record("trigger", now, models.HoneyTokenTrigger{TokenID: "HT-1"})
	d.Record("login", now, models.LoginAuditEvent{Timestamp: now})
	waitFor(t, "the records", func() bool { return d.Stats().Pending == 0 })

	check := func(at time.Time, events, records, history int) {
		t.Helper()
		if err := d.Prune(context.Background(), at); err != nil {
			t.Fatal(err)
		}
		if e, r, h := count(t, d, "events"), count(t, d, "records"), count(t, d, "history"); e != events || r != records || h != history {
			t.Errorf("after %s: %d events, %d records, %d history; want %d, %d, %d", at.Sub(now), e, r, h, events, records, history)
		}
	}
	check(now.Add(time.Hour), n, 6, 2)
	size := d.size()
	check(now.Add(48*time.Hour), 0, 6, 2)
	check(now.Add(96*time.Hour), 0, 4, 0)
	var free int
	if err := d.sql.QueryRow("PRAGMA freelist_count").Scan(&free); err != nil {
		t.Fatal(err)
	}
	if free != 0 {
		t.Errorf("%d pages were not given back (size before %d)", free, size)
	}
	// Numbering continues although the records are gone.
	if _, l := reload(t, d, o); l.LastAlert != 2 || l.LastIncident != 2 {
		t.Errorf("last IDs = %+v", l)
	}
}

func TestLoad_LeavesOutEventsPastRetention(t *testing.T) {
	o := options(t)
	d := openDB(t, o)
	d.Record("event", time.Now(), event(1))
	d.Record("event", time.Now(), event(2))
	closeDB(t, d)
	d = openDB(t, o)
	if _, err := d.sql.Exec("UPDATE events SET received_ns = ? WHERE event_id = 'e1'", time.Now().Add(-48*time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	closeDB(t, d)
	o.Retention = 24 * time.Hour
	d = openDB(t, o)
	defer closeDB(t, d)
	if m, _ := load(t, d); len(m.events) != 1 || m.events[0].EventID != "e2" {
		t.Errorf("events = %+v", m.events)
	}
}

func TestBackup_RestoresAndKeepsSeven(t *testing.T) {
	o := options(t)
	o.BackupDir = t.TempDir()
	other := filepath.Join(o.BackupDir, "keep-me.db")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d := openDB(t, o)
	d.Start()
	if st := d.Stats(); !st.Backups || st.LastBackup.Unix() > 0 {
		t.Errorf("before any backup: %+v", st)
	}
	d.Record("alert", time.Now(), models.Alert{AlertID: "ALT-1"})
	waitFor(t, "the alert", func() bool { return d.Stats().Pending == 0 })
	var last string
	for range BackupsKept + 3 {
		path, err := d.Backup(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		last = path
	}
	d.Record("alert", time.Now(), models.Alert{AlertID: "ALT-2"}) // after the copy
	closeDB(t, d)

	names, err := filepath.Glob(filepath.Join(o.BackupDir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != BackupsKept+1 {
		t.Errorf("backup directory holds %v", names)
	}
	// Restoring is putting a copy where the database was.
	raw, err := os.ReadFile(last)
	if err != nil {
		t.Fatal(err)
	}
	restored := options(t)
	if err := os.MkdirAll(filepath.Dir(restored.Path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(restored.Path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r := openDB(t, restored)
	defer closeDB(t, r)
	if m, _ := load(t, r); len(m.alerts) != 1 || m.alerts[0].AlertID != "ALT-1" {
		t.Errorf("restored alerts = %+v", m.alerts)
	}
	// A restart knows when the last backup was made.
	again := openDB(t, o)
	defer closeDB(t, again)
	if age := time.Since(again.Stats().LastBackup); age < 0 || age > time.Minute {
		t.Errorf("last backup %s ago", age)
	}
}

func TestMaintain_BacksUpWhenDue(t *testing.T) {
	o := options(t)
	o.BackupDir = filepath.Join(t.TempDir(), "new")
	d := openDB(t, o)
	defer closeDB(t, d)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.Maintain(ctx, time.Millisecond); close(done) }()
	waitFor(t, "a backup", func() bool { return d.Stats().LastBackup.Unix() > 0 })
	time.Sleep(30 * time.Millisecond)
	cancel()
	<-done
	names, err := d.backups()
	if err != nil || len(names) != 1 {
		t.Errorf("backups = %v, %v; want one a day", names, err)
	}
}

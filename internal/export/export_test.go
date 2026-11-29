package export

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zafrem/bastion-tracker/internal/metrics"
)

var fast = Options{FlushEvery: 5 * time.Millisecond, RetryMin: time.Millisecond, RetryMax: 5 * time.Millisecond}

type fakeSink struct {
	mu    sync.Mutex
	got   []Record
	errs  []error       // returned in turn before sends succeed
	block chan struct{} // when set, sends wait for it
}

func (f *fakeSink) Name() string { return "fake" }
func (f *fakeSink) Close() error { return nil }
func (f *fakeSink) Send(ctx context.Context, batch []Record) error {
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.errs) > 0 {
		err := f.errs[0]
		f.errs = f.errs[1:]
		return err
	}
	f.got = append(f.got, batch...)
	return nil
}
func (f *fakeSink) records() []Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Record(nil), f.got...)
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func stats(e *Exporter) metrics.ExportStats { return e.Stats()[0] }

func closeWithin(e *Exporter, d time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return e.Close(ctx)
}

func TestExporter_RetriesUntilDelivered(t *testing.T) {
	sink := &fakeSink{errs: []error{errors.New("down"), errors.New("still down")}}
	e := New(fast, sink)
	for i := range 3 {
		e.Export(Event, time.Unix(int64(i), 0), map[string]int{"n": i})
	}
	until(t, "delivery", func() bool { return len(sink.records()) == 3 })
	if err := closeWithin(e, time.Second); err != nil {
		t.Fatal(err)
	}
	for i, r := range sink.records() {
		if string(r.Data) != fmt.Sprintf(`{"n":%d}`, i) || r.Type != Event {
			t.Errorf("record %d: %s %s", i, r.Type, r.Data)
		}
	}
	if s := stats(e); s.Sent != 3 || s.Failures != 2 || s.Dropped != 0 || s.Queued != 0 {
		t.Errorf("stats %+v", s)
	}
}

func TestExporter_DropsARejectedBatchAndGoesOn(t *testing.T) {
	sink := &fakeSink{errs: []error{fmt.Errorf("%w: bad", ErrRejected)}}
	e := New(fast, sink)
	e.Export(Event, time.Now(), 1)
	until(t, "rejection", func() bool { return stats(e).Rejected == 1 })
	e.Export(Event, time.Now(), 2)
	until(t, "the next record", func() bool { return len(sink.records()) == 1 })
	_ = closeWithin(e, time.Second)
}

func TestExporter_NeverBlocksAndStaysBounded(t *testing.T) {
	for name, opts := range map[string]Options{
		"by count": {QueueRecords: 10, BatchRecords: 1},
		"by bytes": {QueueBytes: 100, BatchRecords: 1},
	} {
		t.Run(name, func(t *testing.T) {
			sink := &fakeSink{block: make(chan struct{})}
			e := New(opts, sink)
			start := time.Now()
			for range 1000 {
				e.Export(Event, time.Now(), "0123456789")
			}
			if time.Since(start) > time.Second {
				t.Error("Export waited for a stuck destination")
			}
			s := stats(e)
			if s.Queued > 11 || int(s.Dropped)+s.Queued != 1000 {
				t.Errorf("stats %+v", s)
			}
			// A stuck destination does not hold up shutdown, and what it never took is counted.
			if err := closeWithin(e, 50*time.Millisecond); err == nil {
				t.Error("Close reported success with records undelivered")
			}
			if s := stats(e); s.Dropped != 1000 || s.Queued != 0 {
				t.Errorf("after close %+v", s)
			}
		})
	}
}

func TestExporter_CloseDeliversWhatIsQueued(t *testing.T) {
	sink := &fakeSink{}
	e := New(Options{FlushEvery: time.Hour, BatchRecords: 7}, sink)
	for i := range 100 {
		e.Export(Event, time.Now(), i)
	}
	if err := closeWithin(e, time.Second); err != nil {
		t.Fatal(err)
	}
	if n := len(sink.records()); n != 100 {
		t.Errorf("%d of 100 delivered", n)
	}
	e.Export(Event, time.Now(), "late") // must not panic
	if s := stats(e); s.Dropped != 1 {
		t.Errorf("a record after Close should be counted as dropped: %+v", s)
	}
}

func TestExporter_AStuckDestinationDoesNotHoldUpAnother(t *testing.T) {
	stuck, good := &fakeSink{block: make(chan struct{})}, &fakeSink{}
	e := New(fast, stuck, good)
	e.Export(Alert, time.Now(), 1)
	until(t, "the healthy destination", func() bool { return len(good.records()) == 1 })
	_ = closeWithin(e, 20*time.Millisecond)
}

func readLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not a JSON line: %q: %v", l, err)
		}
		out = append(out, m)
	}
	return out
}

func rec(v string) Record {
	data, _ := json.Marshal(map[string]string{"v": v})
	return Record{Type: Event, Time: time.Date(2026, 11, 29, 1, 2, 3, 4_000_000, time.UTC), Data: data}
}

func TestFile_WritesOneObjectPerLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "tracker.jsonl")
	f, err := NewFile(FileOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// A value containing a line break must not forge a second line.
	if err := f.Send(context.Background(), []Record{rec("a\n{\"record_type\":\"forged\"}"), rec("b")}); err != nil {
		t.Fatal(err)
	}
	lines := readLines(t, path)
	if len(lines) != 2 || lines[0]["record_type"] != "event" || lines[0]["source"] != "bastion-tracker" ||
		lines[0]["time"] != "2026-11-29T01:02:03.004Z" {
		t.Fatalf("lines %v", lines)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("permissions %v (%v), want 0600", info.Mode().Perm(), err)
	}
}

func rotatedFiles(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "tracker-*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestFile_RotatesBySizeAndDeletesOnlyItsOwnOldFiles(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "tracker-notes.jsonl")
	if err := os.WriteFile(other, []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := NewFile(FileOptions{Path: filepath.Join(dir, "tracker.jsonl"), MaxBytes: 150, MaxFiles: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := range 10 {
		if err := f.Send(context.Background(), []Record{rec(fmt.Sprint(i))}); err != nil {
			t.Fatal(err)
		}
	}
	got := rotatedFiles(t, dir)
	if len(got) != 4 { // three rotated plus the unrelated file
		t.Fatalf("files %v", got)
	}
	if _, err := os.Stat(other); err != nil {
		t.Error("an unrelated file was deleted")
	}
	current := readLines(t, filepath.Join(dir, "tracker.jsonl"))
	if len(current) != 1 || current[0]["record"].(map[string]any)["v"] != "9" {
		t.Errorf("current file %v", current)
	}
}

func TestFile_RotatesByAgeEvenWhenIdle(t *testing.T) {
	dir := t.TempDir()
	f, err := NewFile(FileOptions{Path: filepath.Join(dir, "tracker.jsonl"), RotateEvery: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	now := time.Now()
	f.now = func() time.Time { return now }
	if err := f.Send(context.Background(), []Record{rec("a")}); err != nil {
		t.Fatal(err)
	}
	if err := f.Tick(); err != nil || len(rotatedFiles(t, dir)) != 0 {
		t.Fatalf("rotated too early: %v", err)
	}
	now = now.Add(time.Hour)
	if err := f.Tick(); err != nil || len(rotatedFiles(t, dir)) != 1 {
		t.Fatalf("not rotated: %v %v", err, rotatedFiles(t, dir))
	}
	now = now.Add(2 * time.Hour)
	if err := f.Tick(); err != nil || len(rotatedFiles(t, dir)) != 1 {
		t.Errorf("an empty file must not be rotated: %v", rotatedFiles(t, dir))
	}
}

func TestFile_StartsAgainWhenTheFileIsMovedAway(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tracker.jsonl")
	f, err := NewFile(FileOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_ = f.Send(context.Background(), []Record{rec("a")})
	if err := os.Rename(path, path+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := f.Send(context.Background(), []Record{rec("b")}); err != nil {
		t.Fatal(err)
	}
	if lines := readLines(t, path); len(lines) != 1 {
		t.Errorf("new file %v", lines)
	}
}

func TestFile_UnwritablePathFailsAtStart(t *testing.T) {
	if _, err := NewFile(FileOptions{Path: t.TempDir()}); err == nil {
		t.Error("a directory was accepted as the file")
	}
}

func TestSplunk_PostsEventsWithTheToken(t *testing.T) {
	var auth, path string
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, path = r.Header.Get("Authorization"), r.URL.Path
		body, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, `{"text":"Success","code":0}`)
	}))
	defer srv.Close()
	s, err := NewSplunk(SplunkOptions{URL: srv.URL, Token: "secret-token", Index: "bastion"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(context.Background(), []Record{rec("a"), rec("b")}); err != nil {
		t.Fatal(err)
	}
	if auth != "Splunk secret-token" || path != "/services/collector/event" {
		t.Errorf("auth %q path %q", auth, path)
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	var n int
	for dec.More() {
		var ev map[string]any
		if err := dec.Decode(&ev); err != nil {
			t.Fatal(err)
		}
		inner, _ := ev["event"].(map[string]any)
		if ev["sourcetype"] != "bastion:event" || ev["index"] != "bastion" || ev["source"] != "bastion-tracker" ||
			ev["time"] != 1795914123.004 || inner["record_type"] != "event" || inner["record"] == nil {
			t.Errorf("event %v", ev)
		}
		n++
	}
	if n != 2 {
		t.Errorf("%d events in the request", n)
	}
}

func TestSplunk_TellsBadDataFromProblemsWorthRetrying(t *testing.T) {
	for _, c := range []struct {
		status, code int
		rejected     bool
	}{
		{400, 6, true},  // invalid data
		{400, 7, false}, // incorrect index
		{403, 4, false}, // invalid token
		{503, 9, false}, // server busy
		{500, 8, false}, // internal error
		{302, 0, false}, // redirect
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c.status == 302 {
				w.Header().Set("Location", "http://127.0.0.1:1/elsewhere")
			}
			w.WriteHeader(c.status)
			fmt.Fprintf(w, `{"text":"x","code":%d}`, c.code)
		}))
		s, err := NewSplunk(SplunkOptions{URL: srv.URL, Token: "secret-token"})
		if err != nil {
			t.Fatal(err)
		}
		err = s.Send(context.Background(), []Record{rec("a")})
		if err == nil || errors.Is(err, ErrRejected) != c.rejected || strings.Contains(err.Error(), "secret-token") {
			t.Errorf("HTTP %d code %d: %v (want rejected=%v)", c.status, c.code, err, c.rejected)
		}
		srv.Close()
	}
}

func TestSplunk_TrustsAPrivateCertificateOnlyWhenTold(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	untrusting, err := NewSplunk(SplunkOptions{URL: srv.URL, Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if err := untrusting.Send(context.Background(), []Record{rec("a")}); err == nil {
		t.Error("an unknown certificate was accepted")
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	trusting, err := NewSplunk(SplunkOptions{URL: srv.URL, Token: "t", CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	if err := trusting.Send(context.Background(), []Record{rec("a")}); err != nil {
		t.Errorf("with ca_file: %v", err)
	}
}

func TestSplunk_RefusesUnsafeSettings(t *testing.T) {
	for name, o := range map[string]SplunkOptions{
		"plain http to another machine": {URL: "http://splunk.example:8088", Token: "t"},
		"no token":                      {URL: "https://splunk.example:8088"},
		"credentials in the url":        {URL: "https://u:p@splunk.example:8088", Token: "t"},
		"not a url":                     {URL: "splunk", Token: "t"},
		"missing ca file":               {URL: "https://splunk.example:8088", Token: "t", CAFile: "/no/such/file"},
	} {
		if _, err := NewSplunk(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewSplunk(SplunkOptions{URL: "http://localhost:8088", Token: "t"}); err != nil {
		t.Errorf("http to this machine: %v", err)
	}
}

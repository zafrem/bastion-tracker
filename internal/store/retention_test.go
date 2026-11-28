package store

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/zafrem/bastion-tracker/internal/models"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func retaining(maxAge time.Duration, maxTraces int) (*Store, *fakeClock) {
	clock := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	s := New(10, WithTraceRetention(maxAge, maxTraces))
	s.now = clock.now
	return s, clock
}

// add records one event of a trace with a chunk of lineage, as the processor does.
func add(s *Store, trace string, at time.Time) {
	s.UpsertTrace(models.BastionEvent{TraceID: trace, Module: "navigator", EventType: "chunk_retrieved", Status: "passed", Timestamp: at})
	s.AddChunkLineage(trace, models.ChunkLineageEntry{ChunkID: trace + "-chunk"})
}

// held lists which of the traces are still stored, and fails if lineage disagrees.
func held(t *testing.T, s *Store, traces ...string) []string {
	t.Helper()
	var out []string
	for _, id := range traces {
		_, ok := s.GetTrace(id)
		if _, lineage := s.GetLineageSources(id); lineage != ok {
			t.Errorf("trace %s: stored=%v but lineage stored=%v; they must go together", id, ok, lineage)
		}
		if ok {
			out = append(out, id)
		}
	}
	return out
}

func TestTraces_AreCappedAndTheLeastRecentlyActiveGoFirst(t *testing.T) {
	s, c := retaining(0, 3)
	for _, id := range []string{"a", "b", "c"} {
		add(s, id, c.t)
	}
	add(s, "a", c.t) // a is active again, so b is now the least recently active
	add(s, "d", c.t)

	if got, want := held(t, s, "a", "b", "c", "d"), []string{"a", "c", "d"}; !slices.Equal(got, want) {
		t.Errorf("held %v, want %v", got, want)
	}
	st := s.Stats()
	if st.Traces != 3 || st.LineageTraces != 3 || st.TraceCapacity != 3 || st.TracesEvictedForSpace != 1 || st.TracesExpired != 0 {
		t.Errorf("stats = %+v", st)
	}
}

func TestTraces_StayWithinTheCapUnderLoad(t *testing.T) {
	s, c := retaining(0, 100)
	for i := range 10_000 {
		add(s, fmt.Sprint(i), c.t)
	}
	if st := s.Stats(); st.Traces != 100 || st.LineageTraces != 100 {
		t.Errorf("holding %d traces and %d with lineage, want 100 of each", st.Traces, st.LineageTraces)
	}
}

func TestTraces_HaveADefaultCap(t *testing.T) {
	if got := New(10).Stats().TraceCapacity; got != DefaultMaxTraces {
		t.Errorf("trace capacity without an option = %d, want %d", got, DefaultMaxTraces)
	}
	if got := New(10, WithTraceRetention(time.Hour, 0)).Stats().TraceCapacity; got != DefaultMaxTraces {
		t.Errorf("trace capacity for a zero limit = %d, want %d", got, DefaultMaxTraces)
	}
}

func TestTraces_ExpireAfterBeingInactive(t *testing.T) {
	s, c := retaining(time.Hour, 100)
	add(s, "idle", c.t)
	add(s, "busy", c.t)
	c.advance(40 * time.Minute)
	add(s, "busy", c.t)
	c.advance(40 * time.Minute)
	s.Expire() // no new events: the periodic sweep has to do it

	if got, want := held(t, s, "idle", "busy"), []string{"busy"}; !slices.Equal(got, want) {
		t.Errorf("held %v, want %v", got, want)
	}
	if st := s.Stats(); st.TracesExpired != 1 || st.TracesEvictedForSpace != 0 {
		t.Errorf("stats = %+v", st)
	}
	c.advance(2 * time.Hour)
	add(s, "new", c.t) // a write sweeps as well
	if got := held(t, s, "busy", "new"); !slices.Equal(got, []string{"new"}) {
		t.Errorf("held %v after a later write, want only new", got)
	}
}

// Timestamps come from whoever sends the event: they must neither expire a trace at once nor keep it forever.
func TestTraces_AgeIsMeasuredByTrackersClock(t *testing.T) {
	s, c := retaining(time.Hour, 100)
	add(s, "from-the-past", c.t.AddDate(-1, 0, 0))
	add(s, "from-the-future", c.t.AddDate(10, 0, 0))
	s.Expire()
	if got := held(t, s, "from-the-past", "from-the-future"); len(got) != 2 {
		t.Fatalf("held %v right after arrival, want both", got)
	}
	c.advance(2 * time.Hour)
	s.Expire()
	if got := held(t, s, "from-the-past", "from-the-future"); len(got) != 0 {
		t.Errorf("held %v after the retention period, want none", got)
	}
}

func TestTraces_WithoutAnAgeLimitDoNotExpire(t *testing.T) {
	s, c := retaining(0, 100)
	add(s, "a", c.t)
	c.advance(1000 * time.Hour)
	s.Expire()
	if got := held(t, s, "a"); len(got) != 1 {
		t.Error("a trace expired although no age limit is set")
	}
}

func TestTrace_SpansAndLineageAreLimited(t *testing.T) {
	s, c := retaining(0, 10)
	for range MaxSpansPerTrace + 100 {
		add(s, "loop", c.t)
	}
	s.UpsertTrace(models.BastionEvent{TraceID: "loop", Module: "llm", Status: "passed", Timestamp: c.t.Add(time.Second)})

	tr, _ := s.GetTrace("loop")
	if len(tr.Spans) != MaxSpansPerTrace || tr.DroppedSpans != 101 {
		t.Errorf("%d spans kept and %d dropped, want %d and 101", len(tr.Spans), tr.DroppedSpans, MaxSpansPerTrace)
	}
	if tr.Status != "completed" || tr.TotalMs != 1000 {
		t.Errorf("status %s after %d ms: the outcome must be recorded even when its span is not", tr.Status, tr.TotalMs)
	}
	chunks, _ := s.GetLineageSources("loop")
	if len(chunks) != MaxLineagePerTrace {
		t.Errorf("%d lineage entries, want %d", len(chunks), MaxLineagePerTrace)
	}
	if st := s.Stats(); st.SpansDropped != 101 || st.LineageDropped != 100 {
		t.Errorf("stats = %+v", st)
	}
}

func TestRecentTraces_NewestFirst(t *testing.T) {
	s, c := retaining(0, 100)
	for i := range 5 {
		add(s, fmt.Sprint(i), c.t.Add(time.Duration(i)*time.Second))
	}
	var ids []string
	for _, tr := range s.RecentTraces(models.QueryRequest{}, 3) {
		ids = append(ids, tr.TraceID)
	}
	if want := []string{"4", "3", "2"}; !slices.Equal(ids, want) {
		t.Errorf("recent traces %v, want %v", ids, want)
	}
}

// Listing holds the lock that event ingestion needs, so it must stay fast with a full store.
func TestRecentTraces_IsFastWithAFullStore(t *testing.T) {
	s, c := retaining(0, 20_000)
	for i := range 20_000 {
		add(s, fmt.Sprint(i), c.t.Add(time.Duration(i)*time.Millisecond))
	}
	start := time.Now()
	s.RecentTraces(models.QueryRequest{}, 50)
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("listing 50 of 20000 traces took %v", took)
	}
}

func TestTraces_ConcurrentUse(t *testing.T) {
	s := New(10, WithTraceRetention(time.Millisecond, 20))
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 300 {
				id := fmt.Sprint((w + i) % 40)
				add(s, id, time.Now())
				if tr, ok := s.GetTrace(id); ok {
					for _, sp := range tr.Spans {
						_ = sp.Module
					}
				}
				s.RecentTraces(models.QueryRequest{}, 5)
				s.GetLineageSources(id)
				s.Expire()
				s.Stats()
			}
		}()
	}
	wg.Wait()
}

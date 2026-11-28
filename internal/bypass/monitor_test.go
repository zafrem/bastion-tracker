package bypass

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/zafrem/bastion-tracker/internal/models"
)

type sink struct {
	mu      sync.Mutex
	emitted []string // "anomaly_type trigger_event_id"
}

func (s *sink) Process(ev models.BastionEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emitted = append(s.emitted, fmt.Sprint(ev.Data["anomaly_type"], " ", ev.Data["trigger_event_id"]))
}

// settle waits for the asynchronous emissions and returns them in order of their text.
func (s *sink) settle(want int) []string {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		s.mu.Lock()
		n := len(s.emitted)
		s.mu.Unlock()
		if n >= want {
			break
		}
	}
	time.Sleep(50 * time.Millisecond) // let any unexpected extra arrive
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(slices.Values(s.emitted))
}

// referenceDowngrades is the rule written the direct way, keeping every event of the last hour.
type referenceDowngrades map[string][]pipelineSample

type pipelineSample struct {
	kind string
	at   time.Time
}

func (r referenceDowngrades) check(ev models.BastionEvent, now time.Time) bool {
	var kept []pipelineSample
	for _, e := range r[ev.TenantID] {
		if e.at.After(now.Add(-time.Hour)) {
			kept = append(kept, e)
		}
	}
	r[ev.TenantID] = append(kept, pipelineSample{ev.PipelineType, ev.Timestamp})
	if ev.PipelineType != "lite" && ev.PipelineType != "minimal" || len(kept) < 10 {
		return false
	}
	full := 0
	for _, e := range kept {
		if e.kind == "full" {
			full++
		}
	}
	return float64(full)/float64(len(kept)) >= 0.9
}

func TestDowngradeDetection_MatchesTheDirectRule(t *testing.T) {
	for seed := range uint64(5) {
		rng := rand.New(rand.NewPCG(seed, 1))
		got, ref := &sink{}, referenceDowngrades{}
		m := New(nil, got)
		clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		m.now = func() time.Time { return clock }
		var want []string
		for i := range 3000 {
			if rng.IntN(8) == 0 {
				clock = clock.Add(time.Duration(1+rng.IntN(15)) * time.Minute)
			}
			kind := "full"
			if p := rng.IntN(100); p < 6 {
				kind = "lite"
			} else if p < 8 {
				kind = "minimal"
			}
			// Whole minutes, some late; the monitor counts history by the minute.
			ev := models.BastionEvent{EventID: fmt.Sprint(i), TenantID: fmt.Sprint("t", rng.IntN(3)), PipelineType: kind,
				Timestamp: clock.Add(-time.Duration(rng.IntN(70)) * time.Minute)}
			if ref.check(ev, clock) {
				want = append(want, "pipeline_downgrade_anomaly "+ev.EventID)
			}
			m.Check(ev)
		}
		slices.Sort(want)
		if len(want) == 0 {
			t.Fatalf("seed %d: the stream never triggers the rule, so it proves nothing", seed)
		}
		if g := got.settle(len(want)); !slices.Equal(g, want) {
			t.Errorf("seed %d: %d anomalies, the direct rule finds %d", seed, len(g), len(want))
		}
	}
}

func TestCheck_CostDoesNotGrowWithHistory(t *testing.T) {
	m := New([]string{"pii"}, &sink{})
	start := time.Now()
	for i := range 200_000 {
		m.Check(models.BastionEvent{TenantID: "t", PipelineType: "full", Timestamp: time.Now()})
		if i%1000 == 0 && time.Since(start) > 5*time.Second {
			t.Fatalf("only %d of 200000 events checked in 5s: the cost grows with the history", i)
		}
	}
}

func TestCheck_TenantHistoryIsBounded(t *testing.T) {
	m := New(nil, &sink{})
	for i := range MaxTenants + 500 {
		m.Check(models.BastionEvent{TenantID: fmt.Sprint(i), PipelineType: "full", Timestamp: time.Now()})
	}
	st := m.Stats()
	if st.Keys != MaxTenants || st.Capacity != MaxTenants || st.Evicted != 500 {
		t.Errorf("stats = %+v, want %d tenants held and 500 evicted", st, MaxTenants)
	}
}

// A sender controls timestamps; ones in the future must not accumulate.
func TestCheck_FutureTimestampsDoNotAccumulate(t *testing.T) {
	m := New(nil, &sink{})
	for i := range 100_000 {
		m.Check(models.BastionEvent{TenantID: "t", PipelineType: "full", Timestamp: time.Now().Add(time.Duration(i) * time.Hour)})
	}
	if n := m.buckets("t"); n > 61 {
		t.Errorf("%d time buckets held for one tenant, want at most an hour's worth", n)
	}
}

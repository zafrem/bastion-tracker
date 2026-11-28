package anomaly

import (
	"fmt"
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/zafrem/bastion-tracker/internal/models"
)

var start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// meanStddev is the direct calculation over all values.
func meanStddev(values []float64) (float64, float64) {
	if len(values) == 1 {
		return values[0], 0
	}
	sum := 0.0
	for _, v := range values {
		sum += v
	}
	mean := sum / float64(len(values))
	variance := 0.0
	for _, v := range values {
		variance += (v - mean) * (v - mean)
	}
	return mean, math.Sqrt(variance / float64(len(values)-1))
}

// referenceSpike is the baseline rule written the direct way, keeping every event of the window.
type referenceSpike map[string][]time.Time

func (r referenceSpike) record(key string, at time.Time) (spike bool, mean, stddev float64) {
	var kept []time.Time
	for _, t := range r[key] {
		if t.After(at.Add(-time.Hour)) {
			kept = append(kept, t)
		}
	}
	r[key] = append(kept, at)
	if len(r[key]) < 10 {
		return false, 0, 0
	}
	perMinute := map[int64]float64{}
	for _, t := range r[key] {
		perMinute[t.Unix()/60]++
	}
	var counts []float64
	for _, c := range perMinute {
		counts = append(counts, c)
	}
	mean, stddev = meanStddev(counts)
	return stddev > 0 && (perMinute[at.Unix()/60]-mean)/stddev > 3, mean, stddev
}

func TestSpikeDetection_MatchesTheDirectRule(t *testing.T) {
	for seed := range uint64(5) {
		rng := rand.New(rand.NewPCG(seed, 2))
		bt, ref := newBaselineTracker(1, 3), referenceSpike{}
		clock, spikes := start, 0
		for i := range 4000 {
			if rng.IntN(6) == 0 {
				clock = clock.Add(time.Duration(1+rng.IntN(4)) * time.Minute)
			}
			if i%700 == 0 {
				clock = clock.Add(90 * time.Minute) // a gap longer than the window
			}
			// Whole minutes, occasionally late; the tracker counts by the minute.
			at := clock
			if rng.IntN(20) == 0 {
				at = clock.Add(-time.Duration(rng.IntN(30)) * time.Minute)
			}
			burst := 1
			if rng.IntN(150) == 0 {
				burst = 25
			}
			module := fmt.Sprint("m", rng.IntN(2))
			for range burst {
				want, mean, stddev := ref.record(module, at)
				if got := bt.record(module, "e", at); got != want {
					t.Fatalf("seed %d, event %d: spike = %v, the direct rule says %v", seed, i, got, want)
				}
				if want {
					spikes++
				}
				for _, bl := range bt.listBaselines() {
					if bl.Module == module && mean != 0 && (math.Abs(bl.Mean-mean) > 1e-6 || math.Abs(bl.StdDev-stddev) > 1e-6) {
						t.Fatalf("seed %d, event %d: baseline %.6f/%.6f, want %.6f/%.6f", seed, i, bl.Mean, bl.StdDev, mean, stddev)
					}
				}
			}
		}
		if spikes == 0 {
			t.Fatalf("seed %d: the stream never spikes, so it proves nothing", seed)
		}
	}
}

func TestPatternWindow_MatchesTheDirectCount(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 3))
	pw, ref := newPatternWindow(), map[string][]time.Time{}
	clock := start
	for i := range 20_000 {
		clock = clock.Add(time.Duration(rng.IntN(3)) * time.Second)
		at := clock.Add(-time.Duration(rng.IntN(90)) * time.Second) // out of order
		key := fmt.Sprint("u", rng.IntN(5))
		var kept []time.Time
		for _, x := range ref[key] {
			if x.After(at.Add(-time.Minute)) {
				kept = append(kept, x)
			}
		}
		ref[key] = append(kept, at)
		if got, want := pw.add(key, at, time.Minute), len(ref[key]); got != want {
			t.Fatalf("event %d: count = %d, want %d", i, got, want)
		}
	}
}

func TestInspect_CostDoesNotGrowWithHistory(t *testing.T) {
	cfg := defaultCfg()
	cfg.HighFreqUserLimit = 30
	d := New(cfg, &collectingSink{})
	began := time.Now()
	for i := range 200_000 {
		d.Inspect(models.BastionEvent{Module: "vault", EventType: "anonymized", Status: "passed", TenantID: "t", UserID: "u", Timestamp: time.Now()})
		if i%1000 == 0 && time.Since(began) > 5*time.Second {
			t.Fatalf("only %d of 200000 events inspected in 5s: the cost grows with the history", i)
		}
	}
}

func stats(d *Detector) map[string][3]int {
	out := map[string][3]int{}
	for _, s := range d.Stats() {
		out[s.Detector] = [3]int{s.Keys, s.Capacity, s.Evicted}
	}
	return out
}

// Users, traces, modules and event types are chosen by whoever sends events.
func TestInspect_HistoryIsBoundedForHostileInput(t *testing.T) {
	d := New(defaultCfg(), &collectingSink{})
	const n = MaxUsers + 1000
	for i := range n {
		id := fmt.Sprint(i)
		d.Inspect(models.BastionEvent{Module: "m" + id, EventType: "honey_token_" + id, Status: "blocked",
			TenantID: "t", UserID: id, TraceID: id, Timestamp: start})
	}
	got := stats(d)
	for name, capacity := range map[string]int{"baseline": MaxBaselines, "high_freq_user": MaxUsers,
		"repeated_block": MaxUsers, "honey_multi_layer": MaxHoneyTraces} {
		if want := [3]int{capacity, capacity, n - capacity}; got[name] != want {
			t.Errorf("%s: keys, capacity, evicted = %v, want %v", name, got[name], want)
		}
	}
	if got := len(d.Baselines()); got > MaxBaselines {
		t.Errorf("%d baselines listed", got)
	}
}

func TestPatternWindow_LimitsWhatOneKeyAndAllKeysHold(t *testing.T) {
	pw := newPatternWindow()
	var last int
	for range maxPerKey + 5000 {
		last = pw.add("flood", start, time.Hour)
	}
	if last != maxPerKey {
		t.Errorf("one key counts %d events, want it to stop at %d", last, maxPerKey)
	}
	for i := range maxTimestamps/maxPerKey + 50 {
		for range maxPerKey {
			pw.add(fmt.Sprint("k", i), start, time.Hour)
		}
	}
	if pw.total > maxTimestamps {
		t.Errorf("%d timestamps held in total, want at most %d", pw.total, maxTimestamps)
	}
}

func TestSpikeDetection_ScatteredTimestampsDoNotAccumulate(t *testing.T) {
	bt := newBaselineTracker(1, 3)
	for i := range 100_000 {
		bt.record("m", "e", start.Add(-time.Duration(i)*time.Hour)) // ever older: nothing falls out of the window
	}
	if n := bt.buckets("m", "e"); n > 121 {
		t.Errorf("%d time buckets held for one series", n)
	}
}

func TestHoneyLayers_ExpireAfterTenMinutes(t *testing.T) {
	h := newHoneyLayerTracker()
	h.record("a", "vault", start)
	h.record("b", "vault", start.Add(11*time.Minute))
	if n, _ := h.record("a", "navigator", start.Add(11*time.Minute)); n != 1 {
		t.Errorf("a trace seen 11 minutes ago still counts %d modules, want a fresh start", n)
	}
	if n, _ := h.record("b", "sentinel", start.Add(12*time.Minute)); n != 2 {
		t.Errorf("a recent trace counts %d modules, want 2", n)
	}
	for i := range 100 {
		h.record("many", fmt.Sprint(i), start.Add(12*time.Minute))
	}
	if n, _ := h.record("many", "x", start.Add(12*time.Minute)); n > maxModulesPerTrace {
		t.Errorf("%d modules held for one trace, want at most %d", n, maxModulesPerTrace)
	}
}

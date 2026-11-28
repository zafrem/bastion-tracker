package anomaly

// What the detectors remember about past events. Everything here is keyed by values the sender of an event
// controls, so each structure has a fixed upper size, and the cost of adding an event must not grow with the
// amount already remembered: events are processed one at a time.

import (
	"math"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/zafrem/bastion-tracker/internal/bounded"
	"github.com/zafrem/bastion-tracker/internal/metrics"
	"github.com/zafrem/bastion-tracker/internal/models"
)

// Limits on what is remembered. Beyond a limit the least recently seen key is forgotten, and counted in
// tracker_detector_history_evicted_total, since its next events are judged without their past.
const (
	MaxBaselines   = 1_000   // module and event type pairs with a rate baseline
	MaxUsers       = 100_000 // users followed by each per-user rule
	MaxHoneyTraces = 10_000  // traces followed for honey-token hits across modules

	maxPerKey          = 10_000    // events counted for one user; a count stops here
	maxTimestamps      = 1_000_000 // event times held by one per-user rule across all users
	maxModulesPerTrace = 16
	maxKeyPart         = 256 // bytes of a sender-supplied name used in a key

	honeyWindow = 10 * time.Minute
)

func clip(s string) string {
	if len(s) > maxKeyPart {
		return string([]byte(s[:maxKeyPart])) // copy, so the long original can be freed
	}
	return s
}

// ─── Baseline tracking ────────────────────────────────────────────────────────

type baselineKey struct {
	module    string
	eventType string
}

// series counts one kind of event per minute, keeping running totals so that the mean and deviation cost the
// same however many events there have been.
type series struct {
	minutes    map[int64]int64 // Unix minute → events
	events     int64           // sum of the counts
	squares    int64           // sum of the squared counts
	oldest     int64           // smallest minute held
	baseline   models.AnomalyBaseline
	calculated bool
}

func (s *series) drop(minute int64) {
	n := s.minutes[minute]
	s.events -= n
	s.squares -= n * n
	delete(s.minutes, minute)
}

func (s *series) findOldest() {
	first := true
	for m := range s.minutes {
		if first || m < s.oldest {
			s.oldest, first = m, false
		}
	}
}

// add counts an event in minute, after forgetting minutes up to and including cutoff.
func (s *series) add(minute, cutoff int64, maxMinutes int) {
	if s.minutes == nil {
		s.minutes = map[int64]int64{}
	}
	if len(s.minutes) > 0 && s.oldest <= cutoff {
		for m := range s.minutes {
			if m <= cutoff {
				s.drop(m)
			}
		}
		s.findOldest()
	}
	if len(s.minutes) == 0 || minute < s.oldest {
		s.oldest = minute
	}
	n := s.minutes[minute]
	s.minutes[minute] = n + 1
	s.events++
	s.squares += 2*n + 1
	// Timestamps that never leave the window (ever older ones, say) must not pile up.
	for len(s.minutes) > maxMinutes {
		s.drop(s.oldest)
		s.findOldest()
	}
}

// meanStddev returns the mean and sample standard deviation of the per-minute counts.
func (s *series) meanStddev() (float64, float64) {
	n := float64(len(s.minutes))
	if n == 0 {
		return 0, 0
	}
	mean := float64(s.events) / n
	if n == 1 {
		return mean, 0
	}
	variance := (n*float64(s.squares) - float64(s.events)*float64(s.events)) / (n * (n - 1))
	return mean, math.Sqrt(max(variance, 0))
}

type baselineTracker struct {
	mu      sync.Mutex
	series  *bounded.Map[baselineKey, series]
	windowH int
	sigma   float64
}

func newBaselineTracker(windowH int, sigma float64) *baselineTracker {
	return &baselineTracker{series: bounded.New[baselineKey, series](MaxBaselines), windowH: windowH, sigma: sigma}
}

// record counts an event and reports whether its minute is unusually busy compared with the other minutes of
// the window that had events.
func (bt *baselineTracker) record(module, eventType string, at time.Time) bool {
	module, eventType = clip(module), clip(eventType)
	bt.mu.Lock()
	defer bt.mu.Unlock()

	s := bt.series.Touch(baselineKey{module: module, eventType: eventType})
	minute := at.Unix() / 60
	cutoff := at.Add(-time.Duration(bt.windowH)*time.Hour).Unix() / 60
	s.add(minute, cutoff, max(2*bt.windowH*60+1, 1))

	if s.events < 10 {
		return false // too few samples to establish baseline
	}
	mean, stddev := s.meanStddev()
	s.baseline = models.AnomalyBaseline{
		Module:      module,
		EventType:   eventType,
		WindowH:     bt.windowH,
		Mean:        mean,
		StdDev:      stddev,
		SigmaThresh: bt.sigma,
		LastUpdated: time.Now(),
	}
	s.calculated = true

	return stddev > 0 && (float64(s.minutes[minute])-mean)/stddev > bt.sigma
}

func (bt *baselineTracker) listBaselines() []models.AnomalyBaseline {
	bt.mu.Lock()
	defer bt.mu.Unlock()
	out := make([]models.AnomalyBaseline, 0, bt.series.Len())
	bt.series.Each(func(s *series) {
		if s.calculated {
			out = append(out, s.baseline)
		}
	})
	return out
}

func (bt *baselineTracker) stats() metrics.DetectorStats {
	bt.mu.Lock()
	defer bt.mu.Unlock()
	return metrics.DetectorStats{Detector: "baseline", Keys: bt.series.Len(), Capacity: bt.series.Capacity(), Evicted: bt.series.Evicted()}
}

// ─── Pattern rules ────────────────────────────────────────────────────────────

type timeline struct {
	times    []time.Time // oldest first
	lastSeen time.Time   // Tracker's clock
}

// patternWindow counts each key's events within a sliding time window.
type patternWindow struct {
	mu    sync.Mutex
	keys  *bounded.Map[string, timeline]
	total int // timestamps held across all keys
	now   func() time.Time
}

func newPatternWindow() *patternWindow {
	pw := &patternWindow{keys: bounded.New[string, timeline](MaxUsers), now: time.Now}
	pw.keys.OnRemove = func(_ string, t *timeline) { pw.total -= len(t.times) }
	return pw
}

// add records an event for key and returns how many of the key's events fall within the window before it.
func (pw *patternWindow) add(key string, at time.Time, window time.Duration) int {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	now := pw.now()
	pw.keys.Expire(func(t *timeline) bool { return now.Sub(t.lastSeen) > window })

	t := pw.keys.Touch(key)
	t.lastSeen = now
	before := len(t.times)

	cutoff := at.Add(-window)
	expired := 0
	for expired < len(t.times) && !t.times[expired].After(cutoff) {
		expired++
	}
	t.times = t.times[expired:]

	pos := len(t.times)
	if pos > 0 && at.Before(t.times[pos-1]) { // arrived out of order
		pos = sort.Search(len(t.times), func(i int) bool { return t.times[i].After(at) })
	}
	t.times = slices.Insert(t.times, pos, at)
	if len(t.times) > maxPerKey {
		t.times = t.times[1:]
	}

	pw.total += len(t.times) - before
	count := len(t.times)
	for pw.total > maxTimestamps && pw.keys.Len() > 1 {
		pw.keys.Evict() // never this key: it was touched last
	}
	return count
}

func (pw *patternWindow) stats(name string) metrics.DetectorStats {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	return metrics.DetectorStats{Detector: name, Keys: pw.keys.Len(), Capacity: pw.keys.Capacity(), Evicted: pw.keys.Evicted()}
}

type honeyTrace struct {
	modules  map[string]struct{}
	at       time.Time // of the latest hit, as sent
	lastSeen time.Time // Tracker's clock
}

// honeyLayerTracker tracks per-trace honey-token module hits.
type honeyLayerTracker struct {
	mu     sync.Mutex
	traces *bounded.Map[string, honeyTrace]
	now    func() time.Time
}

func newHoneyLayerTracker() *honeyLayerTracker {
	return &honeyLayerTracker{traces: bounded.New[string, honeyTrace](MaxHoneyTraces), now: time.Now}
}

// record notes a hit and returns the modules that have hit the trace's honey-tokens in the last ten minutes.
func (h *honeyLayerTracker) record(traceID, module string, at time.Time) (int, []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	h.traces.Expire(func(t *honeyTrace) bool { return now.Sub(t.lastSeen) > honeyWindow })

	t := h.traces.Touch(clip(traceID))
	if t.modules == nil || t.at.Before(at.Add(-honeyWindow)) {
		t.modules = map[string]struct{}{}
	}
	module = clip(module)
	if _, ok := t.modules[module]; ok || len(t.modules) < maxModulesPerTrace {
		t.modules[module] = struct{}{}
	}
	t.at, t.lastSeen = at, now

	mods := make([]string, 0, len(t.modules))
	for m := range t.modules {
		mods = append(mods, m)
	}
	return len(mods), mods
}

func (h *honeyLayerTracker) stats() metrics.DetectorStats {
	h.mu.Lock()
	defer h.mu.Unlock()
	return metrics.DetectorStats{Detector: "honey_multi_layer", Keys: h.traces.Len(), Capacity: h.traces.Capacity(), Evicted: h.traces.Evicted()}
}

package store

import (
	"container/list"
	"context"
	"time"

	"github.com/zafrem/bastion-tracker/internal/models"
)

// Limits on what is held in memory.
const (
	// DefaultMaxTraces is how many traces are held unless WithTraceRetention says otherwise.
	DefaultMaxTraces = 50_000
	// MaxSpansPerTrace and MaxLineagePerTrace stop one trace ID, reused or looping, from growing without end.
	MaxSpansPerTrace   = 500
	MaxLineagePerTrace = 500
)

// Option customises a Store.
type Option func(*Store)

// WithTraceRetention bounds the traces (with their lineage) held in memory. A trace is removed once it has had
// no activity for maxAge (0 = no age limit). When maxTraces (0 = DefaultMaxTraces) are held, the one that has
// been inactive longest makes room for a new one.
func WithTraceRetention(maxAge time.Duration, maxTraces int) Option {
	return func(s *Store) {
		s.maxAge = maxAge
		if maxTraces > 0 {
			s.maxTraces = maxTraces
		}
	}
}

// traceRecord is everything held for one trace ID; it is removed as a whole.
type traceRecord struct {
	id      string
	trace   *models.Trace // nil while only lineage has arrived
	lineage []models.ChunkLineageEntry
	// lastActive is when Tracker last received something for the trace. Event timestamps are not used: they come
	// from the sender.
	lastActive time.Time
}

// recordLocked returns the record for a trace that has just had activity, creating it if necessary.
func (s *Store) recordLocked(id string) *traceRecord {
	now := s.now()
	s.expireLocked(now)
	if el, ok := s.traces[id]; ok {
		s.activity.MoveToBack(el)
		rec := el.Value.(*traceRecord)
		rec.lastActive = now
		return rec
	}
	for len(s.traces) >= s.maxTraces {
		s.removeLocked(s.activity.Front())
		s.evicted++
	}
	rec := &traceRecord{id: id, lastActive: now}
	s.traces[id] = s.activity.PushBack(rec)
	return rec
}

// lookupLocked returns the record for a trace ID, or nil.
func (s *Store) lookupLocked(id string) *traceRecord {
	if el, ok := s.traces[id]; ok {
		return el.Value.(*traceRecord)
	}
	return nil
}

// expireLocked removes inactive traces. The list is in order of last activity, so it stops at the first one
// that is still current.
func (s *Store) expireLocked(now time.Time) {
	if s.maxAge <= 0 {
		return
	}
	for el := s.activity.Front(); el != nil && now.Sub(el.Value.(*traceRecord).lastActive) > s.maxAge; el = s.activity.Front() {
		s.removeLocked(el)
		s.expired++
	}
}

func (s *Store) removeLocked(el *list.Element) {
	rec := s.activity.Remove(el).(*traceRecord)
	delete(s.traces, rec.id)
	if rec.trace != nil {
		s.traceCount--
	}
	if len(rec.lineage) > 0 {
		s.lineageCount--
	}
}

// Expire drops traces that have been inactive for longer than the retention period.
func (s *Store) Expire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(s.now())
}

// RunExpiry calls Expire at each interval until ctx is cancelled, so that traces also expire while no events
// arrive.
func (s *Store) RunExpiry(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.Expire()
		}
	}
}

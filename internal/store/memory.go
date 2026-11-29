// Package store provides an in-memory ring-buffer store for events and traces.
package store

import (
	"cmp"
	"container/list"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zafrem/bastion-tracker/internal/metrics"
	"github.com/zafrem/bastion-tracker/internal/models"
)

// Store holds recent events and traces in memory (PoC — no external DB required).
type Store struct {
	mu        sync.RWMutex
	events    []models.BastionEvent // ring buffer
	maxEvents int
	head      int // next write position
	count     int // total written

	// Traces and their lineage, bounded by count and age (see retention.go).
	traces       map[string]*list.Element // trace ID → element of activity
	activity     *list.List               // *traceRecord, least recently active first
	maxTraces    int
	maxAge       time.Duration
	traceCount   int // records that have a trace
	lineageCount int // records that have lineage
	// Since start:
	expired, evicted, spansDropped, lineageDropped int

	// Alerts, incidents and honey-token triggers, bounded by count (see records.go).
	incidents       *ledger[models.Incident]
	alerts          *ledger[models.Alert]
	tokens          map[string]*models.HoneyToken
	triggers        map[string]*triggerLog // token_id → triggers
	triggersEvicted int

	now func() time.Time // replaced in tests

	observers atomic.Pointer[[]Observer] // told of every record taken in or changed (see observer.go)
	restored  int                        // events put back at start, which monitoring does not count as received

	// changes is held while a record with a present state is changed and its observers are told, so that they
	// hear of changes in the order they happened.
	changes sync.Mutex

	// Login audit trail — last 10 000 entries (ring-style via slice cap)
	loginAudit []models.LoginAuditEvent
}

// New creates a Store with the given ring-buffer capacity.
func New(maxEvents int, opts ...Option) *Store {
	if maxEvents <= 0 {
		maxEvents = 10000
	}
	s := &Store{
		events:     make([]models.BastionEvent, maxEvents),
		maxEvents:  maxEvents,
		traces:     make(map[string]*list.Element),
		activity:   list.New(),
		maxTraces:  DefaultMaxTraces,
		incidents:  newLedger[models.Incident](DefaultMaxIncidents),
		alerts:     newLedger[models.Alert](DefaultMaxAlerts),
		tokens:     make(map[string]*models.HoneyToken),
		triggers:   make(map[string]*triggerLog),
		loginAudit: make([]models.LoginAuditEvent, 0, 256),
		now:        time.Now,
	}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Stats reports what the store holds, for monitoring.
func (s *Store) Stats() metrics.StoreStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := metrics.StoreStats{
		Events:        min(s.count, s.maxEvents),
		EventCapacity: s.maxEvents,
		EventsWritten: s.count - s.restored,
		Traces:        s.traceCount,
		LineageTraces: s.lineageCount,

		TraceCapacity:         s.maxTraces,
		TracesExpired:         s.expired,
		TracesEvictedForSpace: s.evicted,
		SpansDropped:          s.spansDropped,
		LineageDropped:        s.lineageDropped,

		// Open and resolved are always reported, so their series exist before the first incident.
		Incidents: map[string]int{string(models.IncidentOpen): 0, string(models.IncidentResolved): 0},
		Alerts:    map[[2]string]int{},

		IncidentCapacity:           s.incidents.capacity,
		IncidentsEvictedResolved:   s.incidents.evictedResolved,
		IncidentsEvictedUnresolved: s.incidents.evictedUnresolved,
		AlertCapacity:              s.alerts.capacity,
		AlertsEvictedResolved:      s.alerts.evictedResolved,
		AlertsEvictedUnresolved:    s.alerts.evictedUnresolved,
		TriggersEvicted:            s.triggersEvicted,
	}
	s.incidents.each(func(inc *models.Incident) { st.Incidents[string(inc.Status)]++ })
	s.alerts.each(func(al *models.Alert) { st.Alerts[[2]string{string(al.Status), al.Severity}]++ })
	return st
}

// ─── Events ───────────────────────────────────────────────────────────────────

// AddEvent writes an event into the ring buffer.
func (s *Store) AddEvent(ev models.BastionEvent) {
	s.mu.Lock()
	s.events[s.head] = ev
	s.head = (s.head + 1) % s.maxEvents
	s.count++
	s.mu.Unlock()
	s.observe("event", ev.Timestamp, ev)
}

// GetEvent returns a single event by its ID, or (nil, false) if not found.
func (s *Store) GetEvent(id string) (*models.BastionEvent, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	size := s.maxEvents
	if s.count < size {
		size = s.count
	}
	for i := 0; i < size; i++ {
		idx := ((s.head - 1 - i) + s.maxEvents) % s.maxEvents
		ev := s.events[idx]
		if ev.EventID == id {
			cp := ev
			return &cp, true
		}
	}
	return nil, false
}

// RecentEvents returns the last n events that match the optional query fields.
func (s *Store) RecentEvents(q models.QueryRequest, limit int) []models.BastionEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()

	limit = clampLimit(limit)

	results := make([]models.BastionEvent, 0, initialResultCap)
	size := s.maxEvents
	if s.count < size {
		size = s.count
	}

	for i := 0; i < size && len(results) < limit; i++ {
		idx := ((s.head - 1 - i) + s.maxEvents) % s.maxEvents
		ev := s.events[idx]
		if ev.EventID == "" {
			continue
		}
		if !matchEvent(ev, q) {
			continue
		}
		results = append(results, ev)
	}
	return results
}

func matchEvent(ev models.BastionEvent, q models.QueryRequest) bool {
	if q.Module != "" && ev.Module != q.Module {
		return false
	}
	if q.TenantID != "" && ev.TenantID != q.TenantID {
		return false
	}
	if q.UserID != "" && ev.UserID != q.UserID {
		return false
	}
	if q.Severity != "" && ev.Severity != q.Severity {
		return false
	}
	if q.Status != "" && ev.Status != q.Status {
		return false
	}
	if q.TraceID != "" && ev.TraceID != q.TraceID {
		return false
	}
	if !q.Since.IsZero() && ev.Timestamp.Before(q.Since) {
		return false
	}
	if !q.Until.IsZero() && ev.Timestamp.After(q.Until) {
		return false
	}
	return true
}

// ─── Traces ───────────────────────────────────────────────────────────────────

// UpsertTrace adds or updates a trace from an incoming event.
func (s *Store) UpsertTrace(ev models.BastionEvent) { s.UpsertTraceAt(ev, s.now()) }

// UpsertTraceAt is UpsertTrace for an event Tracker received at the given time, used when restoring saved events.
func (s *Store) UpsertTraceAt(ev models.BastionEvent, received time.Time) {
	if ev.TraceID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rec := s.recordLocked(ev.TraceID, received)
	tr := rec.trace
	if tr == nil {
		tr = &models.Trace{
			TraceID:        ev.TraceID,
			RequestID:      ev.RequestID,
			TenantID:       ev.TenantID,
			UserID:         ev.UserID,
			PipelineType:   ev.PipelineType,
			ModulesUsed:    ev.ModulesUsed,
			ModulesSkipped: ev.ModulesSkipped,
			StartTime:      ev.Timestamp,
			Status:         "in_progress",
		}
		rec.trace = tr
		s.traceCount++
	}

	if tr.PipelineType == "" {
		tr.PipelineType = ev.PipelineType
		tr.ModulesUsed = ev.ModulesUsed
		tr.ModulesSkipped = ev.ModulesSkipped
	}

	span := models.Span{
		SpanID:     ev.SpanID,
		Module:     ev.Module,
		EventType:  ev.EventType,
		StartTime:  ev.Timestamp,
		DurationMs: ev.DurationMs,
		Status:     ev.Status,
		Data:       ev.Data,
	}
	// Later spans are left out rather than earlier ones replaced: readers share the stored slice.
	if len(tr.Spans) < MaxSpansPerTrace {
		tr.Spans = append(tr.Spans, span)
	} else {
		tr.DroppedSpans++
		s.spansDropped++
	}

	if ev.Status == "blocked" || ev.Status == "error" {
		tr.Status = ev.Status
	} else if ev.Module == "llm" || ev.Module == "anchor" {
		tr.Status = "completed"
	}

	if tr.Status == "completed" || tr.Status == "blocked" || tr.Status == "error" {
		now := ev.Timestamp
		tr.EndTime = &now
		tr.TotalMs = now.Sub(tr.StartTime).Milliseconds()
	}
}

// GetTrace returns a trace by ID.
func (s *Store) GetTrace(traceID string) (*models.Trace, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec := s.lookupLocked(traceID)
	if rec == nil || rec.trace == nil {
		return nil, false
	}
	cp := *rec.trace
	return &cp, true
}

// RecentTraces returns the last n traces matching the query, newest first.
func (s *Store) RecentTraces(q models.QueryRequest, limit int) []models.Trace {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 {
		limit = 50
	}
	var matches []*models.Trace
	for el := s.activity.Front(); el != nil; el = el.Next() {
		if tr := el.Value.(*traceRecord).trace; tr != nil && matchTrace(tr, q) {
			matches = append(matches, tr)
		}
	}
	slices.SortFunc(matches, func(a, b *models.Trace) int {
		return cmp.Or(b.StartTime.Compare(a.StartTime), cmp.Compare(a.TraceID, b.TraceID))
	})
	matches = matches[:min(limit, len(matches))]
	out := make([]models.Trace, len(matches))
	for i, tr := range matches {
		out[i] = *tr
	}
	return out
}

func matchTrace(tr *models.Trace, q models.QueryRequest) bool {
	if q.TraceID != "" && tr.TraceID != q.TraceID {
		return false
	}
	if q.UserID != "" && tr.UserID != q.UserID {
		return false
	}
	if q.TenantID != "" && tr.TenantID != q.TenantID {
		return false
	}
	if q.Status != "" && tr.Status != q.Status {
		return false
	}
	if !q.Since.IsZero() && tr.StartTime.Before(q.Since) {
		return false
	}
	return true
}

// ─── Topology ─────────────────────────────────────────────────────────────────

// Topology computes module health from recent events.
func (s *Store) Topology() models.TopologySnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	modules := []string{"sentinel", "vault", "navigator", "anchor"}
	type stat struct {
		count    int
		errors   int
		totalMs  int64
		lastSeen *time.Time
	}
	stats := make(map[string]stat)

	size := s.maxEvents
	if s.count < size {
		size = s.count
	}
	cutoff := time.Now().Add(-5 * time.Minute)
	for i := 0; i < size; i++ {
		idx := ((s.head - 1 - i) + s.maxEvents) % s.maxEvents
		ev := s.events[idx]
		if ev.EventID == "" || ev.Timestamp.Before(cutoff) {
			continue
		}
		st := stats[ev.Module]
		st.count++
		if ev.Status == "error" {
			st.errors++
		}
		st.totalMs += ev.DurationMs
		t := ev.Timestamp
		if st.lastSeen == nil || t.After(*st.lastSeen) {
			st.lastSeen = &t
		}
		stats[ev.Module] = st
	}

	health := make([]models.ModuleHealth, 0, len(modules))
	for _, mod := range modules {
		st := stats[mod]
		mh := models.ModuleHealth{
			Module:      mod,
			Status:      "unknown",
			LastEventAt: st.lastSeen,
		}
		if st.count > 0 {
			mh.LatencyMs = float64(st.totalMs) / float64(st.count)
			mh.ErrorRate = float64(st.errors) / float64(st.count)
			mh.Throughput = float64(st.count) / 300 // per second over 5m window
			switch {
			case mh.ErrorRate > 0.3:
				mh.Status = "down"
			case mh.ErrorRate > 0.1 || mh.LatencyMs > 500:
				mh.Status = "degraded"
			default:
				mh.Status = "healthy"
			}
		}
		health = append(health, mh)
	}
	return models.TopologySnapshot{UpdatedAt: time.Now(), Modules: health}
}

// ─── Pipeline stats ───────────────────────────────────────────────────────────

// PipelineStats returns counts per pipeline type over the last hour.
func (s *Store) PipelineStats() models.PipelineStats {
	s.mu.RLock()
	defer s.mu.RUnlock()

	since := time.Now().Add(-1 * time.Hour)
	breakdown := make(map[string]int64)
	var total int64

	size := s.maxEvents
	if s.count < size {
		size = s.count
	}
	for i := 0; i < size; i++ {
		idx := ((s.head - 1 - i) + s.maxEvents) % s.maxEvents
		ev := s.events[idx]
		if ev.EventID == "" || ev.Timestamp.Before(since) {
			continue
		}
		if ev.PipelineType != "" && ev.Module == "sentinel" {
			breakdown[ev.PipelineType]++
			total++
		}
	}
	return models.PipelineStats{
		PeriodStart:   since,
		PeriodEnd:     time.Now(),
		TotalRequests: total,
		Breakdown:     breakdown,
	}
}

// ─── Incidents ────────────────────────────────────────────────────────────────

func incidentRank(inc *models.Incident) int {
	return rankOf(inc.Status == models.IncidentResolved, inc.Severity)
}

// AddIncident stores a copy of inc. When the store is full, see WithRecordLimits.
func (s *Store) AddIncident(inc *models.Incident) {
	s.changes.Lock()
	defer s.changes.Unlock()
	s.mu.Lock()
	kept := keptIncident(*inc)
	s.incidents.put(kept.IncidentID, incidentRank(kept), kept)
	record := *kept
	s.mu.Unlock()
	s.observe("incident", time.Now(), record)
}

func (s *Store) GetIncident(id string) (*models.Incident, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	inc, ok := s.incidents.get(id)
	if !ok {
		return nil, false
	}
	cp := *inc
	return &cp, true
}

// UpdateIncident replaces a stored incident. It reports false, and stores nothing, if it is no longer held.
func (s *Store) UpdateIncident(inc *models.Incident) bool {
	s.changes.Lock()
	defer s.changes.Unlock()
	s.mu.Lock()
	if _, ok := s.incidents.get(inc.IncidentID); !ok {
		s.mu.Unlock()
		return false
	}
	kept := keptIncident(*inc)
	s.incidents.put(kept.IncidentID, incidentRank(kept), kept)
	record := *kept
	s.mu.Unlock()
	s.observe("incident", time.Now(), record)
	return true
}

// ListIncidents returns the incidents, newest first.
func (s *Store) ListIncidents(statusFilter string) []models.Incident {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return newestFirst(s.incidents,
		func(inc *models.Incident) bool { return statusFilter == "" || string(inc.Status) == statusFilter },
		func(inc *models.Incident) (time.Time, string) { return inc.CreatedAt, inc.IncidentID })
}

// ─── Alerts ───────────────────────────────────────────────────────────────────

func alertRank(al *models.Alert) int {
	return rankOf(al.Status == models.AlertResolved, al.Severity)
}

// AddAlert stores a copy of al. When the store is full, see WithRecordLimits.
func (s *Store) AddAlert(al *models.Alert) {
	s.changes.Lock()
	defer s.changes.Unlock()
	s.mu.Lock()
	kept := keptAlert(*al)
	s.alerts.put(kept.AlertID, alertRank(kept), kept)
	record := *kept
	s.mu.Unlock()
	s.observe("alert", time.Now(), record)
}

// ListAlerts returns the alerts, newest first.
func (s *Store) ListAlerts(statusFilter string) []models.Alert {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return newestFirst(s.alerts,
		func(al *models.Alert) bool { return statusFilter == "" || string(al.Status) == statusFilter },
		func(al *models.Alert) (time.Time, string) { return al.FiredAt, al.AlertID })
}

// changeAlert applies change to a stored alert; change reports whether it applied.
func (s *Store) changeAlert(id string, change func(al *models.Alert, now time.Time) bool) bool {
	s.mu.Lock()
	al, ok := s.alerts.get(id)
	now := time.Now()
	if !ok || !change(al, now) {
		s.mu.Unlock()
		return false
	}
	s.alerts.rerank(id, alertRank(al))
	record := *al
	s.mu.Unlock()
	s.observe("alert", now, record)
	return true
}

func (s *Store) AcknowledgeAlert(id string) bool {
	s.changes.Lock()
	defer s.changes.Unlock()
	return s.changeAlert(id, func(al *models.Alert, now time.Time) bool {
		al.Status = models.AlertAcknowledged
		al.AckedAt = &now
		return true
	})
}

func (s *Store) ResolveAlert(id string) bool {
	s.changes.Lock()
	defer s.changes.Unlock()
	return s.changeAlert(id, func(al *models.Alert, now time.Time) bool {
		al.Status = models.AlertResolved
		al.ResolvedAt = &now
		return true
	})
}

// EscalateAlert raises a firing alert to critical and returns it as escalated.
func (s *Store) EscalateAlert(id string) (models.Alert, bool) {
	s.changes.Lock()
	defer s.changes.Unlock()
	var escalated models.Alert
	ok := s.changeAlert(id, func(al *models.Alert, now time.Time) bool {
		if al.Status != models.AlertFiring {
			return false
		}
		al.EscalatedAt = &now
		al.Severity = "critical"
		escalated = *al
		return true
	})
	return escalated, ok
}

func (s *Store) GetAlert(id string) (*models.Alert, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	al, ok := s.alerts.get(id)
	if !ok {
		return nil, false
	}
	cp := *al
	return &cp, true
}

// ─── Honey-tokens ─────────────────────────────────────────────────────────────

func (s *Store) AddToken(tok *models.HoneyToken) {
	s.changes.Lock()
	defer s.changes.Unlock()
	s.mu.Lock()
	s.tokens[tok.TokenID] = tok
	record := *tok
	s.mu.Unlock()
	s.observe("token", time.Now(), record)
}

// RestoreTrigger adds a trigger saved earlier. The token's counters were saved with the token.
func (s *Store) RestoreTrigger(tr models.HoneyTokenTrigger) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addTriggerLocked(tr)
}

// FinishRestore is called once saved records have been put back. What was left behind in doing so is not counted
// as lost since this start.
func (s *Store) FinishRestore() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked(s.now())
	s.restored = s.count
	s.expired, s.evicted, s.spansDropped, s.lineageDropped, s.triggersEvicted = 0, 0, 0, 0, 0
	s.alerts.evictedResolved, s.alerts.evictedUnresolved = 0, 0
	s.incidents.evictedResolved, s.incidents.evictedUnresolved = 0, 0
}

func (s *Store) addTriggerLocked(tr models.HoneyTokenTrigger) {
	log := s.triggers[tr.TokenID]
	if log == nil {
		log = &triggerLog{}
		s.triggers[tr.TokenID] = log
	}
	if log.add(tr) {
		s.triggersEvicted++
	}
}

func (s *Store) GetToken(id string) (*models.HoneyToken, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tokens[id]
	if !ok {
		return nil, false
	}
	cp := *t
	return &cp, true
}

func (s *Store) ListTokens() []models.HoneyToken {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.HoneyToken, 0, len(s.tokens))
	for _, t := range s.tokens {
		out = append(out, *t)
	}
	return out
}

func (s *Store) DeleteToken(id string) bool {
	s.changes.Lock()
	defer s.changes.Unlock()
	s.mu.Lock()
	_, ok := s.tokens[id]
	if ok {
		delete(s.tokens, id)
	}
	s.mu.Unlock()
	if ok {
		s.observe("token_deleted", time.Now(), id)
	}
	return ok
}

func (s *Store) RecordTrigger(tr models.HoneyTokenTrigger) {
	s.changes.Lock()
	defer s.changes.Unlock()
	s.mu.Lock()
	tok, ok := s.tokens[tr.TokenID]
	if !ok {
		s.mu.Unlock()
		return
	}
	now := tr.TriggeredAt
	tok.TriggerCount++
	tok.LastTriggered = &now
	s.addTriggerLocked(tr)
	token := *tok
	s.mu.Unlock()
	s.observe("trigger", time.Now(), tr)
	s.observe("token", time.Now(), token)
}

func (s *Store) TokenTriggers(tokenID string) []models.HoneyTokenTrigger {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []models.HoneyTokenTrigger{}
	if log := s.triggers[tokenID]; log != nil {
		out = log.appendTo(out)
	}
	return out
}

func (s *Store) AllTriggers() []models.HoneyTokenTrigger {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var all []models.HoneyTokenTrigger
	for _, log := range s.triggers {
		all = log.appendTo(all)
	}
	return all
}

// ─── Chunk lineage (MR-05-003) ────────────────────────────────────────────────

// AddChunkLineage records a single retrieved chunk for a trace.
func (s *Store) AddChunkLineage(traceID string, entry models.ChunkLineageEntry) {
	s.AddChunkLineageAt(traceID, entry, s.now())
}

// AddChunkLineageAt is AddChunkLineage for a chunk Tracker received at the given time.
func (s *Store) AddChunkLineageAt(traceID string, entry models.ChunkLineageEntry, received time.Time) {
	if traceID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.recordLocked(traceID, received)
	if len(rec.lineage) >= MaxLineagePerTrace {
		s.lineageDropped++
		return
	}
	if len(rec.lineage) == 0 {
		s.lineageCount++
	}
	rec.lineage = append(rec.lineage, entry)
}

// GetLineageSources returns the chunk lineage for a trace, sorted by rank.
func (s *Store) GetLineageSources(traceID string) ([]models.ChunkLineageEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec := s.lookupLocked(traceID)
	if rec == nil || len(rec.lineage) == 0 {
		return nil, false
	}
	// Return a copy sorted by rank.
	cp := slices.Clone(rec.lineage)
	slices.SortStableFunc(cp, func(a, b models.ChunkLineageEntry) int { return cmp.Compare(a.Rank, b.Rank) })
	return cp, true
}

// ─── Search ───────────────────────────────────────────────────────────────────

// ─── Dashboard helpers ────────────────────────────────────────────────────────

// DashboardSummary computes the real-time summary for the management dashboard.
func (s *Store) DashboardSummary() models.DashboardSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now()
	cutoff1h := now.Add(-1 * time.Hour)
	cutoff24h := now.Add(-24 * time.Hour)

	size := s.maxEvents
	if s.count < size {
		size = s.count
	}

	var count1h, count24h, blocked1h int64
	moduleCounts := make(map[string]int64)
	honeyTriggers := 0

	for i := 0; i < size; i++ {
		idx := ((s.head - 1 - i) + s.maxEvents) % s.maxEvents
		ev := s.events[idx]
		if ev.EventID == "" {
			continue
		}
		if ev.Timestamp.Before(cutoff24h) {
			break // ring buffer is newest-first; once we pass 24h we're done
		}
		count24h++
		moduleCounts[ev.Module]++
		if ev.Timestamp.After(cutoff1h) {
			count1h++
			if ev.Status == "blocked" {
				blocked1h++
			}
		}
		if models.IsHoneyTokenDetection(ev.EventType) {
			honeyTriggers++
		}
	}

	// Top-5 modules sorted by count.
	type kv struct {
		k string
		v int64
	}
	sorted := make([]kv, 0, len(moduleCounts))
	for k, v := range moduleCounts {
		sorted = append(sorted, kv{k, v})
	}
	for i := 0; i < len(sorted)-1; i++ {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[j].v > sorted[i].v {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}
	top := make([]models.ModuleVolume, 0, 5)
	for _, item := range sorted {
		if len(top) == 5 {
			break
		}
		top = append(top, models.ModuleVolume{Module: item.k, Count: item.v})
	}

	// Count active incidents and firing alerts.
	activeInc := 0
	s.incidents.each(func(inc *models.Incident) {
		if inc.Status != models.IncidentResolved {
			activeInc++
		}
	})
	firingAlerts := 0
	s.alerts.each(func(al *models.Alert) {
		if al.Status == models.AlertFiring {
			firingAlerts++
		}
	})

	return models.DashboardSummary{
		EventCount1h:       count1h,
		EventCount24h:      count24h,
		ActiveIncidents:    activeInc,
		FiringAlerts:       firingAlerts,
		HoneyTokenTriggers: honeyTriggers,
		BlockedRequests1h:  blocked1h,
		TopModules:         top,
		UpdatedAt:          now,
	}
}

// PipelineHealth returns per-module health enriched with events/min throughput.
func (s *Store) PipelineHealth() models.PipelineHealthResponse {
	snap := s.Topology() // existing method
	entries := make([]models.PipelineHealthEntry, 0, len(snap.Modules))
	for _, m := range snap.Modules {
		entries = append(entries, models.PipelineHealthEntry{
			Module:       m.Module,
			Status:       m.Status,
			AvgLatencyMs: m.LatencyMs,
			ErrorRate:    m.ErrorRate,
			EventsPerMin: m.Throughput * 60,
			LastEventAt:  m.LastEventAt,
		})
	}
	return models.PipelineHealthResponse{Modules: entries, UpdatedAt: snap.UpdatedAt}
}

// TenantActivity returns activity counts for a specific tenant.
func (s *Store) TenantActivity(tenantID string) models.TenantActivity {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now()
	cutoff1h := now.Add(-1 * time.Hour)
	size := s.maxEvents
	if s.count < size {
		size = s.count
	}

	var count1h, blocked1h int64
	catBreakdown := make(map[string]int64)
	honeyCount := 0

	for i := 0; i < size; i++ {
		idx := ((s.head - 1 - i) + s.maxEvents) % s.maxEvents
		ev := s.events[idx]
		if ev.EventID == "" || ev.TenantID != tenantID {
			continue
		}
		if ev.Timestamp.Before(cutoff1h) {
			continue
		}
		count1h++
		if ev.Status == "blocked" {
			blocked1h++
		}
		if cat, ok := ev.Labels["category"]; ok && cat != "" {
			catBreakdown[cat]++
		}
		if models.IsHoneyTokenDetection(ev.EventType) {
			honeyCount++
		}
	}

	incCount := 0
	s.incidents.each(func(inc *models.Incident) {
		if inc.TenantID == tenantID {
			incCount++
		}
	})

	return models.TenantActivity{
		TenantID:           tenantID,
		EventCount1h:       count1h,
		IncidentCount:      incCount,
		BlockedCount1h:     blocked1h,
		HoneyTokenTriggers: honeyCount,
		CategoryBreakdown:  catBreakdown,
		UpdatedAt:          now,
	}
}

// EventsPage returns a cursor-paginated page of events.
// cursor is the event_id of the last event on the previous page (empty = start from most recent).
// limit is capped at 200.
func (s *Store) EventsPage(q models.QueryRequest, cursor string, limit int) models.EventsPage {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	size := s.maxEvents
	if s.count < size {
		size = s.count
	}

	// Find the cursor position in the ring.
	startIdx := 0
	if cursor != "" {
		for i := 0; i < size; i++ {
			idx := ((s.head - 1 - i) + s.maxEvents) % s.maxEvents
			if s.events[idx].EventID == cursor {
				startIdx = i + 1 // begin after the cursor
				break
			}
		}
	}

	results := make([]models.BastionEvent, 0, initialResultCap)
	for i := startIdx; i < size && len(results) < limit; i++ {
		idx := ((s.head - 1 - i) + s.maxEvents) % s.maxEvents
		ev := s.events[idx]
		if ev.EventID == "" {
			continue
		}
		if !matchEvent(ev, q) {
			continue
		}
		results = append(results, ev)
	}

	nextCursor := ""
	if len(results) == limit {
		nextCursor = results[len(results)-1].EventID
	}
	return models.EventsPage{
		Events:     results,
		Total:      len(results),
		NextCursor: nextCursor,
	}
}

// ─── Login audit ──────────────────────────────────────────────────────────────

// RecordLogin appends a login audit event; trims to last 10 000.
func (s *Store) RecordLogin(ev models.LoginAuditEvent) {
	s.mu.Lock()
	if len(s.loginAudit) >= 10000 {
		s.loginAudit = s.loginAudit[1:]
	}
	s.loginAudit = append(s.loginAudit, ev)
	s.mu.Unlock()
	s.observe("login", ev.Timestamp, ev)
}

// RecentLogins returns the last n login audit events.
func (s *Store) RecentLogins(limit int) []models.LoginAuditEvent {
	limit = clampLimit(limit)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.loginAudit) <= limit {
		out := make([]models.LoginAuditEvent, len(s.loginAudit))
		copy(out, s.loginAudit)
		return out
	}
	start := len(s.loginAudit) - limit
	out := make([]models.LoginAuditEvent, limit)
	copy(out, s.loginAudit[start:])
	return out
}

// ─── Search (keyword) ─────────────────────────────────────────────────────────

func (s *Store) SearchEvents(keyword string, limit int) []models.BastionEvent {
	limit = clampLimit(limit)
	s.mu.RLock()
	defer s.mu.RUnlock()

	results := make([]models.BastionEvent, 0, initialResultCap)
	size := s.maxEvents
	if s.count < size {
		size = s.count
	}
	kw := strings.ToLower(keyword)
	for i := 0; i < size && len(results) < limit; i++ {
		idx := ((s.head - 1 - i) + s.maxEvents) % s.maxEvents
		ev := s.events[idx]
		if ev.EventID == "" {
			continue
		}
		if kw == "" || strings.Contains(strings.ToLower(ev.EventType), kw) ||
			strings.Contains(strings.ToLower(ev.Module), kw) ||
			strings.Contains(strings.ToLower(ev.TenantID), kw) {
			results = append(results, ev)
		}
	}
	return results
}

// maxResultLimit is the most rows one query may return. Larger requests are clamped, not rejected: callers
// that need more page through with a cursor. The clamp also bounds every allocation sized by the caller's limit.
const maxResultLimit = 10000

// clampLimit applies the default (100) to a missing or non-positive limit and the ceiling to a huge one.
func clampLimit(limit int) int {
	if limit <= 0 {
		return 100
	}
	if limit > maxResultLimit {
		return maxResultLimit
	}
	return limit
}

// initialResultCap is the fixed starting capacity of a result slice. Results grow by append up to the (clamped)
// limit, so no allocation is ever sized by a caller-supplied value.
const initialResultCap = 64

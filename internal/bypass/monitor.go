// Package bypass detects suspicious pipeline bypass anomalies.
package bypass

import (
	"sync"
	"time"

	"github.com/zafrem/bastion-tracker/internal/bounded"
	"github.com/zafrem/bastion-tracker/internal/models"
)

// EventSink receives synthesised anomaly events.
type EventSink interface {
	Process(ev models.BastionEvent)
}

// Monitor tracks per-tenant pipeline history and detects bypass anomalies.
type Monitor struct {
	mu              sync.Mutex
	history         *bounded.Map[string, tenantHistory]
	sensitiveLabels map[string]struct{}
	sink            EventSink
	now             func() time.Time // replaced in tests
}

// New creates a Monitor. sensitiveLabels are label keys that indicate sensitive data.
func New(sensitiveLabels []string, sink EventSink) *Monitor {
	m := &Monitor{
		history:         bounded.New[string, tenantHistory](MaxTenants),
		sensitiveLabels: make(map[string]struct{}),
		sink:            sink,
		now:             time.Now,
	}
	for _, l := range sensitiveLabels {
		m.sensitiveLabels[l] = struct{}{}
	}
	return m
}

// Check inspects an event for bypass anomalies and emits security events if found.
func (m *Monitor) Check(ev models.BastionEvent) {
	if ev.TenantID == "" || ev.PipelineType == "" {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	prior := m.recordLocked(ev)
	m.detectLocked(ev, prior)
}

// Replay rebuilds the monitor's history from an event seen before, without reporting anything.
func (m *Monitor) Replay(ev models.BastionEvent) {
	if ev.TenantID == "" || ev.PipelineType == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recordLocked(ev)
}

// recordLocked adds an event to its tenant's history and returns what the history held before.
func (m *Monitor) recordLocked(ev models.BastionEvent) pipelineCount {
	// Update the tenant's history of the last hour; prior is what it held before this event.
	now := m.now()
	m.history.Expire(func(h *tenantHistory) bool { return now.Sub(h.lastSeen) > historyWindow })
	tenant := ev.TenantID
	if len(tenant) > maxTenantID {
		tenant = string([]byte(tenant[:maxTenantID]))
	}
	h := m.history.Touch(tenant)
	h.lastSeen = now
	cutoff := now.Add(-historyWindow).Unix() / 60
	h.prune(cutoff)
	prior := h.sum
	// A timestamp in the future counts as now, so that it ages like any other.
	if minute := min(ev.Timestamp.Unix(), now.Unix()) / 60; minute > cutoff {
		h.add(minute, ev.PipelineType == "full")
	}
	return prior
}

// detectLocked reports what is unusual about an event, given its tenant's history before it.
func (m *Monitor) detectLocked(ev models.BastionEvent, prior pipelineCount) {
	// Anomaly 1: event carries a sensitive label but vault was skipped.
	if len(m.sensitiveLabels) > 0 && len(ev.ModulesSkipped) > 0 {
		for k := range ev.Labels {
			if _, sensitive := m.sensitiveLabels[k]; sensitive {
				for _, mod := range ev.ModulesSkipped {
					if mod == "vault" {
						m.emit(ev, "sensitive_label_vault_skipped",
							"event carries sensitive label '"+k+"' but vault module was skipped")
						return
					}
				}
			}
		}
	}

	// Anomaly 2: tenant used full pipeline ≥90% of recent history, then suddenly lite/minimal.
	if ev.PipelineType == "lite" || ev.PipelineType == "minimal" {
		if prior.total >= 10 && float64(prior.full)/float64(prior.total) >= 0.9 {
			m.emit(ev, "pipeline_downgrade_anomaly",
				"tenant switched from full pipeline (≥90% history) to "+ev.PipelineType)
		}
	}
}

func (m *Monitor) emit(trigger models.BastionEvent, anomalyType, reason string) {
	if m.sink == nil {
		return
	}
	anomaly := models.BastionEvent{
		Module:    "security",
		EventType: "bypass_anomaly_detected",
		Severity:  "warning",
		Status:    "error",
		Timestamp: time.Now(),
		TenantID:  trigger.TenantID,
		UserID:    trigger.UserID,
		TraceID:   trigger.TraceID,
		Data: map[string]any{
			"anomaly_type":     anomalyType,
			"reason":           reason,
			"trigger_event_id": trigger.EventID,
			"pipeline_type":    trigger.PipelineType,
		},
	}
	go m.sink.Process(anomaly)
}

// Package incidents manages the lifecycle of security incidents.
package incidents

import (
	"fmt"
	"sync/atomic"
	"time"

	"github.com/zafrem/bastion-tracker/internal/metrics"
	"github.com/zafrem/bastion-tracker/internal/models"
	"github.com/zafrem/bastion-tracker/internal/store"
)

// Manager creates and updates incidents.
type Manager struct {
	store *store.Store
	seq   atomic.Int64
}

// New creates a Manager backed by the given store.
func New(s *store.Store) *Manager {
	return &Manager{store: s}
}

// honeyTokenTitle returns a human-readable incident title for a honey-token event type.
func honeyTokenTitle(ev models.BastionEvent) string {
	tokenID, _ := ev.Data["honey_token_id"].(string)
	if tokenID == "" {
		tokenID, _ = ev.Data["token_id"].(string)
	}
	layer := map[string]string{ // #nosec G101 -- event-type names, not credentials
		"honey_token_triggered":  "triggered",
		"honey_token_accessed":   "data-layer access (Vault)",
		"honey_token_retrieved":  "search-layer retrieval (Navigator)",
		"honey_token_referenced": "input-layer reference (Sentinel)",
		"honey_token_leaked":     "output-layer leak (Sentinel)",
	}
	lbl := layer[ev.EventType]
	if lbl == "" {
		lbl = ev.EventType
	}
	if tokenID != "" {
		return fmt.Sprintf("Honey-token %s: %s", lbl, tokenID)
	}
	return fmt.Sprintf("Honey-token %s", lbl)
}

// AutoCreate inspects an event and creates an incident if it warrants one.
func (m *Manager) AutoCreate(ev models.BastionEvent) *models.Incident {
	var title, desc string
	switch {
	case models.IsHoneyTokenDetection(ev.EventType):
		title = honeyTokenTitle(ev)
		desc = fmt.Sprintf("Honey-token detection at %s layer — potential intrusion (module: %s).", ev.EventType, ev.Module)
	// Sentinel sends injection_blocked; prompt_injection_detected is the name older senders used.
	case ev.EventType == "injection_blocked" || ev.EventType == "prompt_injection_detected":
		title = "Prompt injection attempt detected"
		desc = fmt.Sprintf("Sentinel blocked a prompt injection from user %s.", ev.UserID)
	case ev.EventType == "cross_tenant_attempt":
		title = "Cross-tenant access attempt"
		desc = fmt.Sprintf("User %s attempted to access another tenant's data.", ev.UserID)
	default:
		return nil
	}

	if ev.Severity != "critical" && ev.Severity != "error" {
		if !models.IsHoneyTokenDetection(ev.EventType) {
			return nil
		}
	}

	seq := m.seq.Add(1)
	inc := &models.Incident{
		IncidentID:  fmt.Sprintf("INC-%04d", seq),
		Title:       title,
		Severity:    ev.Severity,
		Status:      models.IncidentOpen,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
		TenantID:    ev.TenantID,
		Description: desc,
		EventIDs:    []string{ev.EventID},
	}

	m.store.AddIncident(inc)
	metrics.IncidentsCreated.WithLabelValues(inc.Severity).Inc()
	return inc
}

// Resolve closes an open incident.
func (m *Manager) Resolve(incidentID, notes string) (*models.Incident, bool) {
	inc, ok := m.store.GetIncident(incidentID)
	if !ok {
		return nil, false
	}
	now := time.Now()
	inc.Status = models.IncidentResolved
	inc.ResolvedAt = &now
	inc.UpdatedAt = now
	if notes != "" {
		inc.Notes = notes
	}
	if !m.store.UpdateIncident(inc) {
		return nil, false // removed to make room while being resolved
	}
	kept, ok := m.store.GetIncident(incidentID)
	return kept, ok
}

// Resume continues numbering after the highest ID number used before, so that IDs are not given out twice.
func (m *Manager) Resume(lastID int64) {
	for {
		cur := m.seq.Load()
		if lastID <= cur || m.seq.CompareAndSwap(cur, lastID) {
			return
		}
	}
}

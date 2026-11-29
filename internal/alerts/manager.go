// Package alerts evaluates alert rules against incoming events and dispatches notifications.
package alerts

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync/atomic"
	"time"

	"github.com/zafrem/bastion-tracker/internal/config"
	"github.com/zafrem/bastion-tracker/internal/metrics"
	"github.com/zafrem/bastion-tracker/internal/models"
	"github.com/zafrem/bastion-tracker/internal/notify"
	"github.com/zafrem/bastion-tracker/internal/store"
)

// Manager evaluates configurable alert rules and dispatches notifications.
type Manager struct {
	rules     []config.AlertRule
	store     *store.Store
	notifiers map[string]notify.Notifier // channel name → notifier
	seq       atomic.Int64
}

// New creates an alert Manager with per-channel notifiers.
// The notifiers map keys should match rule Channel names ("slack", "email", "webhook").
func New(rules []config.AlertRule, s *store.Store, notifiers map[string]notify.Notifier) *Manager {
	if notifiers == nil {
		notifiers = map[string]notify.Notifier{}
	}
	// Create the series up front so the first firing or delivery failure shows in increase().
	for _, r := range rules {
		metrics.AlertsFired.WithLabelValues(r.Name, r.Severity)
	}
	for channel := range notifiers {
		metrics.Notifications.WithLabelValues(channel, "success")
		metrics.Notifications.WithLabelValues(channel, "failure")
	}
	return &Manager{rules: rules, store: s, notifiers: notifiers}
}

// Evaluate checks an event against all rules and fires matching alerts.
func (m *Manager) Evaluate(ev models.BastionEvent) []*models.Alert {
	var fired []*models.Alert
	for _, rule := range m.rules {
		if !matches(rule.Condition, ev) {
			continue
		}
		seq := m.seq.Add(1)
		now := time.Now()
		al := &models.Alert{
			AlertID:  fmt.Sprintf("ALT-%04d", seq),
			RuleName: rule.Name,
			Severity: rule.Severity,
			Status:   models.AlertFiring,
			Message:  fmt.Sprintf("Rule %q matched %s.%s (tenant=%s)", rule.Name, ev.Module, ev.EventType, ev.TenantID),
			Module:   ev.Module,
			TenantID: ev.TenantID,
			FiredAt:  now,
		}
		m.store.AddAlert(al)
		metrics.AlertsFired.WithLabelValues(rule.Name, rule.Severity).Inc()
		fired = append(fired, al)

		// Dispatch to configured channels asynchronously.
		if len(rule.Channels) > 0 {
			go m.dispatch(rule, al)
		}
	}
	return fired
}

func (m *Manager) dispatch(rule config.AlertRule, al *models.Alert) {
	for _, ch := range rule.Channels {
		n, ok := m.notifiers[ch]
		if !ok {
			log.Printf("[alerts] unknown notification channel %q for rule %s", ch, rule.Name)
			metrics.Notifications.WithLabelValues(metrics.Other, "unknown_channel").Inc()
			continue
		}
		if err := n.Notify(al.RuleName, al.Message, al.Severity); err != nil {
			log.Printf("[alerts] notify %s failed for rule %s: %v", ch, rule.Name, err)
			metrics.Notifications.WithLabelValues(ch, "failure").Inc()
			continue
		}
		metrics.Notifications.WithLabelValues(ch, "success").Inc()
	}
}

// StartBackgroundTasks runs a ticker that auto-resolves and escalates alerts per rule config.
// Call once from main; blocks until ctx is cancelled.
func (m *Manager) StartBackgroundTasks(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.runLifecycleTick()
		}
	}
}

func (m *Manager) runLifecycleTick() {
	now := time.Now()
	firing := m.store.ListAlerts(string(models.AlertFiring))
	for _, al := range firing {
		rule := m.ruleByName(al.RuleName)
		if rule == nil {
			continue
		}
		// Auto-resolve.
		if rule.AutoResolveAfter != "" {
			d, err := time.ParseDuration(rule.AutoResolveAfter)
			if err == nil && now.Sub(al.FiredAt) >= d {
				if m.store.ResolveAlert(al.AlertID) {
					log.Printf("[alerts] auto-resolved %s (rule=%s)", al.AlertID, rule.Name)
				}
				continue
			}
		}
		// Escalate if not yet escalated.
		if rule.EscalateAfter != "" && al.EscalatedAt == nil {
			d, err := time.ParseDuration(rule.EscalateAfter)
			if err == nil && now.Sub(al.FiredAt) >= d {
				// Notify with the alert as escalated; al is the copy taken before.
				if escalated, ok := m.store.EscalateAlert(al.AlertID); ok {
					log.Printf("[alerts] escalated %s (rule=%s)", al.AlertID, rule.Name)
					if len(rule.Channels) > 0 {
						go m.dispatch(*rule, &escalated)
					}
				}
			}
		}
	}
}

func (m *Manager) ruleByName(name string) *config.AlertRule {
	for i := range m.rules {
		if m.rules[i].Name == name {
			return &m.rules[i]
		}
	}
	return nil
}

// matches checks whether an event satisfies a rule condition string.
//
// Supported condition formats:
//
//	module.event_type   — exact match on both fields
//	*.event_type        — any module, specific event_type
//	module.*            — any event_type from a specific module
//	severity:<level>    — any event at this severity
//	status:<status>     — any event with this status
//	bare_event_type     — match event_type regardless of module (no dot)
//	detection:honey_token — any module reporting that a honey-token was touched
func matches(cond string, ev models.BastionEvent) bool {
	if cond == "detection:honey_token" {
		return models.IsHoneyTokenDetection(ev.EventType)
	}
	// severity:<level>
	if rest, ok := strings.CutPrefix(cond, "severity:"); ok {
		return ev.Severity == rest
	}
	// status:<status>
	if rest, ok := strings.CutPrefix(cond, "status:"); ok {
		return ev.Status == rest
	}
	// module.event_type  /  *.event_type  /  module.*
	if dot := strings.Index(cond, "."); dot >= 0 {
		module, evType := cond[:dot], cond[dot+1:]
		moduleMatch := module == "*" || module == ev.Module
		evTypeMatch := evType == "*" || evType == ev.EventType
		return moduleMatch && evTypeMatch
	}
	// bare event_type
	return cond == ev.EventType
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

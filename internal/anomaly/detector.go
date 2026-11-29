// Package anomaly provides statistical baseline tracking and pattern-based
// anomaly detection for the Tracker management layer.
package anomaly

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/zafrem/bastion-tracker/internal/config"
	"github.com/zafrem/bastion-tracker/internal/metrics"
	"github.com/zafrem/bastion-tracker/internal/models"
)

// Sink receives detected anomaly events for further processing (incident creation,
// WebSocket broadcast, NATS publish).
type Sink interface {
	OnAnomaly(ev models.AnomalyEvent)
}

// ─── Detector ─────────────────────────────────────────────────────────────────

// Detector integrates statistical baseline + pattern rules.
type Detector struct {
	cfg         config.AnomalyConfig
	baseline    *baselineTracker
	blockWindow *patternWindow
	userWindow  *patternWindow
	honeyLayers *honeyLayerTracker
	sink        Sink

	mu        sync.Mutex
	detected  []models.AnomalyEvent
	replaying bool // history is being rebuilt: report nothing (see Replay)
}

// New creates a Detector with the given configuration and anomaly sink.
func New(cfg config.AnomalyConfig, sink Sink) *Detector {
	return &Detector{
		cfg:         cfg,
		baseline:    newBaselineTracker(cfg.WindowHours, cfg.SigmaThreshold),
		blockWindow: newPatternWindow(),
		userWindow:  newPatternWindow(),
		honeyLayers: newHoneyLayerTracker(),
		sink:        sink,
		detected:    make([]models.AnomalyEvent, 0),
	}
}

// Inspect examines an inbound event and emits anomaly events when patterns fire.
func (d *Detector) Inspect(ev models.BastionEvent) {
	if !d.cfg.Enabled {
		return
	}
	at := ev.Timestamp
	if at.IsZero() {
		at = time.Now()
	}

	// ── Statistical baseline ──────────────────────────────────────────────────
	if isStatBaseline := d.baseline.record(ev.Module, ev.EventType, at); isStatBaseline {
		d.fire(models.AnomalyEvent{
			AnomalyID:   newID(),
			Pattern:     "statistical_spike",
			Severity:    "warning",
			TenantID:    ev.TenantID,
			UserID:      ev.UserID,
			TraceID:     ev.TraceID,
			DetectedAt:  at,
			Description: fmt.Sprintf("event rate for %s.%s exceeds %.1fσ above baseline", ev.Module, ev.EventType, d.cfg.SigmaThreshold),
			Evidence:    map[string]any{"module": ev.Module, "event_type": ev.EventType},
		})
	}

	// ── High-frequency user ───────────────────────────────────────────────────
	if ev.UserID != "" && d.cfg.HighFreqUserLimit > 0 {
		key := clip(ev.TenantID) + ":" + clip(ev.UserID)
		count := d.userWindow.add(key, at, time.Minute)
		if count == d.cfg.HighFreqUserLimit {
			d.fire(models.AnomalyEvent{
				AnomalyID:   newID(),
				Pattern:     "high_freq_user",
				Severity:    "warning",
				TenantID:    ev.TenantID,
				UserID:      ev.UserID,
				TraceID:     ev.TraceID,
				DetectedAt:  at,
				Description: fmt.Sprintf("user %s exceeded %d requests/minute", ev.UserID, d.cfg.HighFreqUserLimit),
				Evidence:    map[string]any{"count_per_min": count, "limit": d.cfg.HighFreqUserLimit},
			})
		}
	}

	// ── Repeated block ────────────────────────────────────────────────────────
	if ev.Status == "blocked" && ev.UserID != "" && d.cfg.RepeatedBlockCount > 0 {
		window := 5 * time.Minute
		if d.cfg.RepeatedBlockWindow != "" {
			if parsed, err := time.ParseDuration(d.cfg.RepeatedBlockWindow); err == nil {
				window = parsed
			}
		}
		key := "block:" + clip(ev.TenantID) + ":" + clip(ev.UserID)
		count := d.blockWindow.add(key, at, window)
		if count >= d.cfg.RepeatedBlockCount {
			d.fire(models.AnomalyEvent{
				AnomalyID:   newID(),
				Pattern:     "repeated_block",
				Severity:    "critical",
				TenantID:    ev.TenantID,
				UserID:      ev.UserID,
				TraceID:     ev.TraceID,
				DetectedAt:  at,
				Description: fmt.Sprintf("user %s blocked %d times in %s", ev.UserID, count, window),
				Evidence:    map[string]any{"block_count": count, "window": window.String()},
			})
		}
	}

	// ── Cross-tenant signal ───────────────────────────────────────────────────
	if ev.EventType == "cross_tenant_attempt" {
		d.fire(models.AnomalyEvent{
			AnomalyID:   newID(),
			Pattern:     "cross_tenant_signal",
			Severity:    "critical",
			TenantID:    ev.TenantID,
			UserID:      ev.UserID,
			TraceID:     ev.TraceID,
			DetectedAt:  at,
			Description: fmt.Sprintf("cross-tenant data access attempt by user %s", ev.UserID),
			Evidence:    map[string]any{"event_id": ev.EventID},
		})
	}

	// ── Honey-token multi-layer ───────────────────────────────────────────────
	if models.IsHoneyTokenDetection(ev.EventType) && ev.TraceID != "" {
		layerCount, mods := d.honeyLayers.record(ev.TraceID, ev.Module, at)
		if layerCount >= 2 {
			d.fire(models.AnomalyEvent{
				AnomalyID:   newID(),
				Pattern:     "honey_multi_layer",
				Severity:    "critical",
				TenantID:    ev.TenantID,
				UserID:      ev.UserID,
				TraceID:     ev.TraceID,
				DetectedAt:  at,
				Description: fmt.Sprintf("confirmed intrusion: honey-token triggered across %d modules (%v)", layerCount, mods),
				Evidence:    map[string]any{"modules": mods, "layer_count": layerCount},
			})
		}
	}

	// ── Off-hours access ──────────────────────────────────────────────────────
	if d.cfg.ActiveHoursStart != 0 || d.cfg.ActiveHoursEnd != 0 {
		hour := at.Hour()
		if hour < d.cfg.ActiveHoursStart || hour >= d.cfg.ActiveHoursEnd {
			d.fire(models.AnomalyEvent{
				AnomalyID:   newID(),
				Pattern:     "off_hours_access",
				Severity:    "warning",
				TenantID:    ev.TenantID,
				UserID:      ev.UserID,
				TraceID:     ev.TraceID,
				DetectedAt:  at,
				Description: fmt.Sprintf("access at %02d:00 outside active hours (%d–%d)", hour, d.cfg.ActiveHoursStart, d.cfg.ActiveHoursEnd),
				Evidence:    map[string]any{"hour": hour, "active_start": d.cfg.ActiveHoursStart, "active_end": d.cfg.ActiveHoursEnd},
			})
		}
	}
}

// Stats describes the history each rule holds, for monitoring.
func (d *Detector) Stats() []metrics.DetectorStats {
	return []metrics.DetectorStats{
		d.baseline.stats(),
		d.userWindow.stats("high_freq_user"),
		d.blockWindow.stats("repeated_block"),
		d.honeyLayers.stats(),
	}
}

// Baselines returns a snapshot of all active statistical baselines.
func (d *Detector) Baselines() []models.AnomalyBaseline {
	return d.baseline.listBaselines()
}

// Recent returns anomaly events detected in the last 24 hours.
func (d *Detector) Recent() []models.AnomalyEvent {
	cutoff := time.Now().Add(-24 * time.Hour)
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]models.AnomalyEvent, 0)
	for _, ev := range d.detected {
		if ev.DetectedAt.After(cutoff) {
			out = append(out, ev)
		}
	}
	return out
}

// Replay rebuilds the detector's history from an event seen before, without reporting anything. It must not run
// at the same time as Inspect: call it before live events arrive.
func (d *Detector) Replay(ev models.BastionEvent) {
	d.setReplaying(true)
	defer d.setReplaying(false)
	d.Inspect(ev)
}

func (d *Detector) setReplaying(on bool) {
	d.mu.Lock()
	d.replaying = on
	d.mu.Unlock()
}

func (d *Detector) fire(ev models.AnomalyEvent) {
	d.mu.Lock()
	if d.replaying {
		d.mu.Unlock()
		return
	}
	metrics.Anomalies.WithLabelValues(ev.Pattern, ev.Severity).Inc()
	// Keep last 1000 events in memory.
	if len(d.detected) >= 1000 {
		d.detected = d.detected[1:]
	}
	d.detected = append(d.detected, ev)
	d.mu.Unlock()

	if d.sink != nil {
		d.sink.OnAnomaly(ev)
	}
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

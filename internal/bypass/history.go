package bypass

import (
	"time"

	"github.com/zafrem/bastion-tracker/internal/metrics"
)

// MaxTenants is how many tenants' pipeline history is remembered; the least recently seen one makes room.
// Tenant IDs come from whoever sends events.
const MaxTenants = 10_000

const (
	historyWindow = time.Hour
	maxTenantID   = 256 // bytes of a tenant ID used as a key
)

type pipelineCount struct{ total, full int }

// tenantHistory counts a tenant's events of the last hour per minute, with running totals, so that judging an
// event costs the same however busy the tenant is.
type tenantHistory struct {
	minutes  map[int64]pipelineCount // Unix minute → events
	sum      pipelineCount
	oldest   int64
	lastSeen time.Time // Tracker's clock
}

// prune forgets minutes up to and including cutoff.
func (h *tenantHistory) prune(cutoff int64) {
	if len(h.minutes) == 0 || h.oldest > cutoff {
		return
	}
	first := true
	for m, c := range h.minutes {
		switch {
		case m <= cutoff:
			h.sum.total -= c.total
			h.sum.full -= c.full
			delete(h.minutes, m)
		case first || m < h.oldest:
			h.oldest, first = m, false
		}
	}
}

func (h *tenantHistory) add(minute int64, full bool) {
	if h.minutes == nil {
		h.minutes = map[int64]pipelineCount{}
	}
	if len(h.minutes) == 0 || minute < h.oldest {
		h.oldest = minute
	}
	c := h.minutes[minute]
	c.total++
	h.sum.total++
	if full {
		c.full++
		h.sum.full++
	}
	h.minutes[minute] = c
}

// Stats describes the history held, for monitoring.
func (m *Monitor) Stats() metrics.DetectorStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	return metrics.DetectorStats{Detector: "pipeline_bypass", Keys: m.history.Len(), Capacity: m.history.Capacity(), Evicted: m.history.Evicted()}
}

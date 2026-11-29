package anomaly

import (
	"testing"
	"time"

	"github.com/zafrem/bastion-tracker/internal/config"
	"github.com/zafrem/bastion-tracker/internal/models"
)

// Replaying history after a restart reports nothing, but counts towards what happens next.
func TestReplay_RemembersWithoutReporting(t *testing.T) {
	got := &collectingSink{}
	d := New(config.AnomalyConfig{Enabled: true, RepeatedBlockCount: 3, RepeatedBlockWindow: "5m"}, got)
	ev := models.BastionEvent{Module: "sentinel", EventType: "injection_blocked", Status: "blocked", UserID: "u1", Timestamp: time.Now()}
	for range 5 { // enough to fire three times
		d.Replay(ev)
	}
	if len(got.events) != 0 || len(d.Recent()) != 0 {
		t.Fatalf("replaying reported %+v", got.events)
	}
	d.Inspect(ev)
	if len(got.events) != 1 || got.events[0].Pattern != "repeated_block" || got.events[0].Evidence["block_count"] != 6 {
		t.Errorf("after the replay: %+v", got.events)
	}
}

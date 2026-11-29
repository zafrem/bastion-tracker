package bypass

import (
	"testing"
	"time"

	"github.com/zafrem/bastion-tracker/internal/models"
)

// Replaying history after a restart reports nothing, but counts towards what happens next.
func TestReplay_RemembersWithoutReporting(t *testing.T) {
	got := &sink{}
	m := New([]string{"pii"}, got)
	ev := models.BastionEvent{EventID: "old", TenantID: "t1", PipelineType: "full", Timestamp: time.Now(),
		Labels: map[string]string{"pii": "yes"}, ModulesSkipped: []string{"vault"}}
	for range 20 {
		m.Replay(ev)
	}
	m.Replay(models.BastionEvent{}) // events without a tenant are ignored
	m.Check(models.BastionEvent{EventID: "new", TenantID: "t1", PipelineType: "lite", Timestamp: time.Now()})
	if emitted := got.settle(1); len(emitted) != 1 || emitted[0] != "pipeline_downgrade_anomaly new" {
		t.Errorf("reported %q", emitted)
	}
}

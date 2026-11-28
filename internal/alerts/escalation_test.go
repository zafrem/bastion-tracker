package alerts

import (
	"testing"
	"time"

	"github.com/zafrem/bastion-tracker/internal/config"
	"github.com/zafrem/bastion-tracker/internal/models"
	"github.com/zafrem/bastion-tracker/internal/notify"
	"github.com/zafrem/bastion-tracker/internal/store"
)

type sent struct{ rule, severity string }

type recorder chan sent

func (r recorder) Notify(rule, _, severity string) error {
	r <- sent{rule, severity}
	return nil
}

func (r recorder) next(t *testing.T) sent {
	t.Helper()
	select {
	case s := <-r:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("no notification sent")
		return sent{}
	}
}

func TestEscalation_NotifiesWithTheEscalatedSeverity(t *testing.T) {
	rec := make(recorder, 10)
	s := store.New(10)
	m := New([]config.AlertRule{{Name: "r", Condition: "m.e", Severity: "warning", Channels: []string{"c"}, EscalateAfter: "0s"}},
		s, map[string]notify.Notifier{"c": rec})

	fired := m.Evaluate(models.BastionEvent{Module: "m", EventType: "e"})
	if got := rec.next(t); got != (sent{"r", "warning"}) {
		t.Fatalf("first notification %+v", got)
	}

	m.runLifecycleTick()
	if got := rec.next(t); got != (sent{"r", "critical"}) {
		t.Errorf("escalation notified as %+v, want severity critical", got)
	}
	if al, ok := s.GetAlert(fired[0].AlertID); !ok || al.Severity != "critical" || al.EscalatedAt == nil {
		t.Errorf("stored alert %+v", al)
	}

	m.runLifecycleTick()
	select {
	case got := <-rec:
		t.Errorf("an alert escalates once, but sent again: %+v", got)
	case <-time.After(100 * time.Millisecond):
	}
}

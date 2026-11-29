package store

import (
	"testing"
	"time"

	"github.com/zafrem/bastion-tracker/internal/models"
)

func TestObserver_SeesEveryRecordAndChange(t *testing.T) {
	s := New(10)
	var kinds []string
	var statuses []string
	s.AddObserver(func(kind string, at time.Time, record any) {
		if at.IsZero() {
			t.Errorf("%s: no time", kind)
		}
		s.Stats() // the store must not be locked while it tells
		kinds = append(kinds, kind)
		switch r := record.(type) {
		case models.Alert:
			statuses = append(statuses, string(r.Status)+"/"+r.Severity)
		case models.Incident:
			statuses = append(statuses, string(r.Status))
		}
	})

	s.AddEvent(models.BastionEvent{EventID: "e1", Timestamp: time.Now()})
	s.AddAlert(&models.Alert{AlertID: "a1", Status: models.AlertFiring, Severity: "warning"})
	s.EscalateAlert("a1")
	s.AcknowledgeAlert("a1")
	s.ResolveAlert("a1")
	inc := &models.Incident{IncidentID: "i1", Status: models.IncidentOpen}
	s.AddIncident(inc)
	inc.Status = models.IncidentResolved
	s.UpdateIncident(inc)
	s.RecordLogin(models.LoginAuditEvent{Username: "ops", Timestamp: time.Now()})
	// Nothing changed, nothing to tell.
	s.AcknowledgeAlert("nope")
	s.EscalateAlert("a1")
	s.UpdateIncident(&models.Incident{IncidentID: "nope"})

	wantKinds := []string{"event", "alert", "alert", "alert", "alert", "incident", "incident", "login"}
	wantStatuses := []string{"firing/warning", "firing/critical", "acknowledged/critical", "resolved/critical", "open", "resolved"}
	equal(t, "kinds", kinds, wantKinds)
	equal(t, "statuses", statuses, wantStatuses)

	// Every observer is told.
	second := 0
	s.AddObserver(func(string, time.Time, any) { second++ })
	kinds = nil
	s.AddToken(&models.HoneyToken{TokenID: "HT-1"})
	s.RecordTrigger(models.HoneyTokenTrigger{TokenID: "HT-1", TriggeredAt: time.Now()})
	s.DeleteToken("HT-1")
	s.DeleteToken("HT-1")
	s.RecordTrigger(models.HoneyTokenTrigger{TokenID: "HT-1"})
	equal(t, "token kinds", kinds, []string{"token", "trigger", "token", "token_deleted"})
	if second != 4 {
		t.Errorf("the second observer was told %d times, want 4", second)
	}
}

func equal(t *testing.T, what string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: %v, want %v", what, got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("%s: %v, want %v", what, got, want)
		}
	}
}

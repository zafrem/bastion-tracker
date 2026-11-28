package store

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zafrem/bastion-tracker/internal/models"
)

var epoch = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func alert(n int, severity string, status models.AlertStatus) *models.Alert {
	return &models.Alert{AlertID: fmt.Sprintf("A%d", n), Severity: severity, Status: status,
		FiredAt: epoch.Add(time.Duration(n) * time.Second)}
}

func incident(n int, severity string, status models.IncidentStatus) *models.Incident {
	return &models.Incident{IncidentID: fmt.Sprintf("I%d", n), Severity: severity, Status: status,
		CreatedAt: epoch.Add(time.Duration(n) * time.Second)}
}

func alertIDs(s *Store) (ids []string) {
	for _, a := range s.ListAlerts("") {
		ids = append(ids, a.AlertID)
	}
	return ids
}

func incidentIDs(s *Store) (ids []string) {
	for _, i := range s.ListIncidents("") {
		ids = append(ids, i.IncidentID)
	}
	return ids
}

func wantIDs(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("held (newest first) %v, want %v", got, want)
	}
}

func TestAlerts_ResolvedOnesMakeRoomFirst_OldestResolutionFirst(t *testing.T) {
	s := New(10, WithRecordLimits(3, 0))
	for n := 1; n <= 3; n++ {
		s.AddAlert(alert(n, "warning", models.AlertFiring))
	}
	s.ResolveAlert("A3")
	s.ResolveAlert("A2")
	s.AddAlert(alert(4, "info", models.AlertFiring))
	wantIDs(t, alertIDs(s), "A4", "A2", "A1") // A3 was resolved first
	s.AddAlert(alert(5, "info", models.AlertFiring))
	wantIDs(t, alertIDs(s), "A5", "A4", "A1")

	st := s.Stats()
	if st.AlertCapacity != 3 || st.AlertsEvictedResolved != 2 || st.AlertsEvictedUnresolved != 0 {
		t.Errorf("stats %+v", st)
	}
}

func TestAlerts_AmongUnresolvedTheLeastSevereOldestGoes(t *testing.T) {
	s := New(10, WithRecordLimits(3, 0))
	s.AddAlert(alert(1, "critical", models.AlertFiring))
	s.AddAlert(alert(2, "warning", models.AlertFiring))
	s.AddAlert(alert(3, "warning", models.AlertFiring))
	s.AcknowledgeAlert("A2") // acknowledged is still unresolved: it keeps its place
	s.AddAlert(alert(4, "warning", models.AlertFiring))
	wantIDs(t, alertIDs(s), "A4", "A3", "A1")
	if got := s.Stats().AlertsEvictedUnresolved; got != 1 {
		t.Errorf("unresolved evictions = %d", got)
	}
}

// A flood of low-severity matches must not push out what matters.
func TestAlerts_ALessSevereNewcomerDoesNotDisplaceAMoreSevereAlert(t *testing.T) {
	s := New(10, WithRecordLimits(2, 0))
	s.AddAlert(alert(1, "critical", models.AlertFiring))
	s.AddAlert(alert(2, "critical", models.AlertFiring))
	for n := 3; n < 50; n++ {
		s.AddAlert(alert(n, "warning", models.AlertFiring))
	}
	wantIDs(t, alertIDs(s), "A2", "A1")
	if got := s.Stats().AlertsEvictedUnresolved; got != 47 {
		t.Errorf("the 47 alerts not kept must be counted, got %d", got)
	}
	if s.AcknowledgeAlert("A10") {
		t.Error("an alert that was not kept cannot be acknowledged")
	}
}

func TestAlerts_EscalationRaisesProtection(t *testing.T) {
	s := New(10, WithRecordLimits(2, 0))
	s.AddAlert(alert(1, "warning", models.AlertFiring))
	s.AddAlert(alert(2, "error", models.AlertFiring))
	s.EscalateAlert("A1") // now critical
	s.AddAlert(alert(3, "error", models.AlertFiring))
	wantIDs(t, alertIDs(s), "A3", "A1")
}

func TestAlerts_TheStoreKeepsItsOwnCopy(t *testing.T) {
	s := New(10)
	a := alert(1, "warning", models.AlertFiring)
	s.AddAlert(a)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); s.EscalateAlert("A1"); s.ResolveAlert("A1") }()
	_ = a.Severity + string(a.Status) // the caller reads its alert while sending notifications
	wg.Wait()
	if a.Severity != "warning" || a.Status != models.AlertFiring {
		t.Errorf("the caller's alert was changed: %+v", a)
	}
}

func TestIncidents_Limit(t *testing.T) {
	s := New(10, WithRecordLimits(0, 3))
	s.AddIncident(incident(1, "critical", models.IncidentOpen))
	s.AddIncident(incident(2, "error", models.IncidentOpen))
	s.AddIncident(incident(3, "warning", models.IncidentOpen))
	resolved, _ := s.GetIncident("I1")
	resolved.Status = models.IncidentResolved
	if !s.UpdateIncident(resolved) {
		t.Fatal("update failed")
	}
	s.AddIncident(incident(4, "warning", models.IncidentOpen))
	wantIDs(t, incidentIDs(s), "I4", "I3", "I2") // the resolved one went first
	s.AddIncident(incident(5, "error", models.IncidentOpen))
	wantIDs(t, incidentIDs(s), "I5", "I4", "I2") // then the oldest of the least severe
	if s.UpdateIncident(resolved) {
		t.Error("updating a removed incident must not bring it back")
	}
	wantIDs(t, incidentIDs(s), "I5", "I4", "I2")
	st := s.Stats()
	if st.IncidentCapacity != 3 || st.IncidentsEvictedResolved != 1 || st.IncidentsEvictedUnresolved != 1 {
		t.Errorf("stats %+v", st)
	}
}

func TestRecords_DefaultLimits(t *testing.T) {
	st := New(10, WithRecordLimits(0, -1)).Stats()
	if st.AlertCapacity != DefaultMaxAlerts || st.IncidentCapacity != DefaultMaxIncidents {
		t.Errorf("stats %+v", st)
	}
}

// Names and IDs come from whoever sends events; a stored record must not keep megabytes of them.
func TestRecords_LongSenderTextIsCut(t *testing.T) {
	s := New(10)
	long := strings.Repeat("é", 1<<20)
	s.AddAlert(&models.Alert{AlertID: "a", Module: long, TenantID: long, Message: long})
	s.AddIncident(&models.Incident{IncidentID: "i", TenantID: long, Title: long, Description: long, EventIDs: []string{long}})
	inc, _ := s.GetIncident("i")
	inc.Notes = long
	s.UpdateIncident(inc)
	s.AddToken(&models.HoneyToken{TokenID: "t"})
	s.RecordTrigger(models.HoneyTokenTrigger{TriggerID: long, TokenID: "t", UserID: long, TenantID: long, SourceIP: long, EventID: long})

	a, _ := s.GetAlert("a")
	inc, _ = s.GetIncident("i")
	tr := s.TokenTriggers("t")[0]
	for name, v := range map[string]string{"module": a.Module, "tenant": a.TenantID, "event id": inc.EventIDs[0],
		"incident tenant": inc.TenantID, "user": tr.UserID, "source ip": tr.SourceIP, "trigger id": tr.TriggerID} {
		if len(v) > MaxIdentifier || !strings.HasPrefix(long, v) || v == "" {
			t.Errorf("%s kept %d bytes", name, len(v))
		}
	}
	for name, v := range map[string]string{"message": a.Message, "title": inc.Title, "description": inc.Description} {
		if len(v) > MaxText || !strings.HasPrefix(long, v) || v == "" {
			t.Errorf("%s kept %d bytes", name, len(v))
		}
	}
	if len(inc.Notes) > MaxNotes || inc.Notes == "" {
		t.Errorf("notes kept %d bytes", len(inc.Notes))
	}
}

func TestTriggers_KeepTheFirstAndTheLatest(t *testing.T) {
	s := New(10)
	s.AddToken(&models.HoneyToken{TokenID: "noisy"})
	s.AddToken(&models.HoneyToken{TokenID: "quiet"})
	s.RecordTrigger(models.HoneyTokenTrigger{TokenID: "quiet", EventID: "q"})
	const n = 5000
	for i := range n {
		s.RecordTrigger(models.HoneyTokenTrigger{TokenID: "noisy", EventID: fmt.Sprint(i)})
	}
	got := s.TokenTriggers("noisy")
	var want []string
	for i := range FirstTriggersKept {
		want = append(want, fmt.Sprint(i))
	}
	for i := n - LatestTriggersKept; i < n; i++ {
		want = append(want, fmt.Sprint(i))
	}
	var ids []string
	for _, tr := range got {
		ids = append(ids, tr.EventID)
	}
	if !slices.Equal(ids, want) {
		t.Errorf("kept %d triggers, want the first %d and the latest %d in order", len(ids), FirstTriggersKept, LatestTriggersKept)
	}
	if len(s.TokenTriggers("quiet")) != 1 || len(s.AllTriggers()) != len(want)+1 {
		t.Error("a noisy token must not push out another token's triggers")
	}
	tok, _ := s.GetToken("noisy")
	if tok.TriggerCount != n {
		t.Errorf("trigger count %d, want every trigger counted", tok.TriggerCount)
	}
	if got := s.Stats().TriggersEvicted; got != n-len(want) {
		t.Errorf("evicted %d", got)
	}
}

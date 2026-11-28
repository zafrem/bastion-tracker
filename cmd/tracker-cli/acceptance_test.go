package main

// What the other modules (and Tracker itself) send must be handled: accepted, and acted on only where it should be.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zafrem/bastion-tracker/internal/config"
	"github.com/zafrem/bastion-tracker/internal/events"
	"github.com/zafrem/bastion-tracker/internal/models"
)

func moduleEvent(id, module, eventType, severity, status, trace string, data map[string]any) models.BastionEvent {
	return models.BastionEvent{EventID: id, Module: module, EventType: eventType, Severity: severity, Status: status,
		TraceID: trace, TenantID: "t", UserID: "u", Data: data}
}

// Modules describe outcomes in their own words, some in capitals.
func TestEveryStatusWordIsAccepted(t *testing.T) {
	s, _, proc, _, _, _, _, signer, _, _ := buildComponents(config.Defaults())
	for sent, stored := range map[string]string{
		"": "", "passed": "passed", "blocked": "blocked", "in_progress": "in_progress", "detected": "detected",
		"anonymized": "anonymized", "started": "started", "drift_detected": "drift_detected", "stable": "stable",
		"insufficient": "insufficient", "PASSED": "passed", "BLOCKED": "blocked", "SANITIZED": "sanitized", "WARNING": "warning",
	} {
		id := "ev-" + sent
		proc.Process(moduleEvent(id, "sentinel", "output_validated", "info", sent, "trace-"+sent, nil))
		got, ok := s.GetEvent(id)
		if !ok {
			t.Errorf("status %q: event rejected", sent)
			continue
		}
		if got.Status != stored {
			t.Errorf("status %q stored as %q, want %q", sent, got.Status, stored)
		}
		if signer != nil && !signer.Verify(*got) {
			t.Errorf("status %q: the stored event does not verify", sent)
		}
	}
	if tr, _ := s.GetTrace("trace-BLOCKED"); tr == nil || tr.Status != "blocked" {
		t.Errorf("an output blocked by Sentinel must mark its trace blocked: %+v", tr)
	}
}

func TestStatusThatIsNotAWordIsRejected(t *testing.T) {
	s, _, proc, _, _, _, _, _, _, _ := buildComponents(config.Defaults())
	for i, status := range []string{"two words", strings.Repeat("a", 33), "line\nbreak", "-x", "1st", "ok;"} {
		id := string(rune('a' + i))
		proc.Process(moduleEvent(id, "sentinel", "output_validated", "info", status, "", nil))
		if _, ok := s.GetEvent(id); ok {
			t.Errorf("status %q accepted", status)
		}
	}
}

func TestHoneyTokenLifecycleIsNotADetection(t *testing.T) {
	s, _, proc, _, _, _, _, _, _, det := buildComponents(config.Defaults())
	data := map[string]any{"honey_token_id": "HT-0001"}
	for i, kind := range []string{"honey_token_created", "honey_token_injected"} {
		proc.Process(moduleEvent(kind, "vault", kind, "info", []string{"created", "injected"}[i], "trace-1", data))
	}
	proc.Process(moduleEvent("k", "navigator", "honey_token_injected", "info", "injected", "trace-1", data))
	if n := len(s.AllTriggers()); n != 0 {
		t.Errorf("creating and planting a honey-token recorded %d triggers", n)
	}
	if n := len(s.ListIncidents("")); n != 0 {
		t.Errorf("creating and planting a honey-token opened %d incidents", n)
	}
	if n := s.DashboardSummary().HoneyTokenTriggers; n != 0 {
		t.Errorf("dashboard counts %d honey-token triggers", n)
	}
	if n := s.TenantActivity("t").HoneyTokenTriggers; n != 0 {
		t.Errorf("tenant activity counts %d honey-token triggers", n)
	}
	for _, a := range det.Recent() {
		if a.Pattern == "honey_multi_layer" {
			t.Errorf("lifecycle events raised %s", a.Pattern)
		}
	}

	// A real access is still caught, including one the schema does not name yet.
	proc.Process(moduleEvent("a", "vault", "honey_token_accessed", "critical", "detected", "trace-2", data))
	proc.Process(moduleEvent("b", "anchor", "honey_token_exfiltrated", "critical", "detected", "trace-3", data))
	if n := len(s.AllTriggers()); n != 2 {
		t.Errorf("%d triggers for two detections", n)
	}
	if n := len(s.ListIncidents("")); n != 2 {
		t.Errorf("%d incidents for two detections", n)
	}
}

// Tracker reads the subjects it publishes on. Acting on its own reports would repeat them without end.
func TestTrackersOwnReportsAreRecordedButNotActedOn(t *testing.T) {
	cfg := config.Defaults()
	cfg.Alerting.Rules = []config.AlertRule{{Name: "any-critical", Condition: "severity:critical", Severity: "critical"}}
	s, _, proc, _, _, _, _, _, mon, det := buildComponents(cfg)
	hooked := 0
	proc.AddHook(func(models.BastionEvent) { hooked++ })

	for _, own := range []events.TrackerEvent{
		events.EventHoneyTokenAlert("HT-0001", "trg", "t", "trace-1"),
		events.EventIncidentCreated("INC-0001", "title", "critical", "t", "trace-1"),
		events.EventLineageCompleted("trace-1", "audit", "t", 3),
	} {
		wire, err := json.Marshal(own)
		if err != nil {
			t.Fatal(err)
		}
		var ev models.BastionEvent
		if err := json.Unmarshal(wire, &ev); err != nil {
			t.Fatal(err)
		}
		proc.Process(ev)
		if _, ok := s.GetEvent(own.EventID); !ok {
			t.Errorf("%s: not recorded", own.EventType)
		}
	}
	if a, i, tr := len(s.ListAlerts("")), len(s.ListIncidents("")), len(s.AllTriggers()); a+i+tr != 0 {
		t.Errorf("own reports raised %d alerts, %d incidents, %d triggers", a, i, tr)
	}
	if _, ok := s.GetTrace("trace-1"); ok {
		t.Error("asking about a trace must not add to it")
	}
	if hooked != 0 || len(det.Recent()) != 0 {
		t.Errorf("own reports reached the observers %d times", hooked)
	}
	_ = mon

	// Only those reports are exempt: claiming to be Tracker does not hide an intrusion.
	proc.Process(moduleEvent("forged", "tracker", "honey_token_accessed", "critical", "detected", "trace-2",
		map[string]any{"honey_token_id": "HT-0001"}))
	if len(s.AllTriggers()) != 1 || len(s.ListAlerts("")) != 1 || hooked != 1 {
		t.Error("an event merely labelled as Tracker's must be handled like any other")
	}
}

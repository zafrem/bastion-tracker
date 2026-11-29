package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zafrem/bastion-tracker/internal/config"
	"github.com/zafrem/bastion-tracker/internal/models"
)

func TestExport_OffUnlessConfigured(t *testing.T) {
	cfg := config.Defaults()
	s, _, _, _, _, _, _, _, _, _ := buildComponents(cfg)
	if e, err := startExport(cfg.Export, s); e != nil || err != nil {
		t.Errorf("exporter %v, err %v", e, err)
	}
}

func TestExport_BadSettingsAreRefused(t *testing.T) {
	s, _, _, _, _, _, _, _, _, _ := buildComponents(config.Defaults())
	for name, c := range map[string]config.ExportConfig{
		"bad duration":         {File: config.ExportFileConfig{Path: filepath.Join(t.TempDir(), "a.jsonl"), RotateEvery: "daily"}},
		"splunk without token": {Splunk: config.ExportSplunkConfig{URL: "https://splunk.example:8088"}},
	} {
		if _, err := startExport(c, s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// An injected request reaches the log destination as an event, with the alert and the incident it caused.
func TestExport_EventsAlertsAndIncidentsReachTheFile(t *testing.T) {
	cfg := config.Defaults()
	cfg.Export.File.Path = filepath.Join(t.TempDir(), "tracker.jsonl")
	s, _, proc, _, _, _, _, _, _, _ := buildComponents(cfg)
	e, err := startExport(cfg.Export, s)
	if err != nil {
		t.Fatal(err)
	}
	proc.Process(models.BastionEvent{EventID: "inj-1", Module: "sentinel", EventType: "injection_blocked",
		Severity: "critical", Status: "blocked", TenantID: "acme", UserID: "alice", Timestamp: time.Now()})
	s.RecordLogin(models.LoginAuditEvent{Timestamp: time.Now(), Username: "ops", Success: false})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(cfg.Export.File.Path)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var l struct {
			Type   string         `json:"record_type"`
			Record map[string]any `json:"record"`
		}
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		seen[l.Type]++
		if l.Type == "event" && l.Record["event_id"] == "inj-1" {
			seen["the event"]++
			if sig, _ := l.Record["signature"].(string); sig == "" {
				t.Error("the exported event is not signed")
			}
		}
	}
	for _, want := range []string{"the event", "alert", "incident", "login"} {
		if seen[want] == 0 {
			t.Errorf("no %s in the file: %v", want, seen)
		}
	}
}

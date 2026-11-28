package main

import (
	"slices"
	"testing"
	"time"

	"github.com/zafrem/bastion-tracker/internal/config"
)

func TestStoreUsesTheConfiguredTraceLimit(t *testing.T) {
	cfg := config.Defaults()
	cfg.Storage.MaxTraces = 7
	s, _, _, _, _, _, _, _, _, _ := buildComponents(cfg)
	if got := s.Stats().TraceCapacity; got != 7 {
		t.Errorf("trace capacity = %d, want 7", got)
	}
}

func TestRetentionDays(t *testing.T) {
	for days, want := range map[int]time.Duration{
		-1: 0, 0: 0, 1: 24 * time.Hour, 30: 720 * time.Hour, 1 << 40: 36500 * 24 * time.Hour,
	} {
		if got := retention(days); got != want {
			t.Errorf("retention(%d) = %v, want %v", days, got, want)
		}
	}
}

func TestMetricsReportEveryDetector(t *testing.T) {
	_, _, proc, _, _, _, _, _, _, det := buildComponents(config.Defaults())
	var names []string
	for _, source := range detectors(det, proc.BypassMonitor()) {
		for _, st := range source() {
			names = append(names, st.Detector)
		}
	}
	want := []string{"baseline", "high_freq_user", "repeated_block", "honey_multi_layer", "pipeline_bypass"}
	if !slices.Equal(names, want) {
		t.Errorf("detectors reported: %v, want %v", names, want)
	}
}

func TestRecordLimitsFollowTheConfiguration(t *testing.T) {
	cfg := config.Defaults()
	cfg.Storage.MaxAlerts, cfg.Storage.MaxIncidents = 7, 8
	s, _, _, _, _, _, _, _, _, _ := buildComponents(cfg)
	if st := s.Stats(); st.AlertCapacity != 7 || st.IncidentCapacity != 8 {
		t.Errorf("alert and incident limits %d and %d, want 7 and 8", st.AlertCapacity, st.IncidentCapacity)
	}
}

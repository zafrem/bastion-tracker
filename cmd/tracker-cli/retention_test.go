package main

import (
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

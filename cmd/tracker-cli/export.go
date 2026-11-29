package main

import (
	"fmt"
	"log"
	"time"

	"github.com/zafrem/bastion-tracker/internal/config"
	"github.com/zafrem/bastion-tracker/internal/export"
	"github.com/zafrem/bastion-tracker/internal/store"
)

// exportFlushTimeout is how long shutdown waits for queued records to be delivered.
const exportFlushTimeout = 5 * time.Second

// startExport sends the store's records to the configured log destinations. It returns nil when none is
// configured, and an error for settings that cannot work, so that logs are not silently lost.
func startExport(cfg config.ExportConfig, s *store.Store) (*export.Exporter, error) {
	var sinks []export.Sink
	if f := cfg.File; f.Path != "" {
		var every time.Duration
		if f.RotateEvery != "" {
			d, err := time.ParseDuration(f.RotateEvery)
			if err != nil || d <= 0 {
				return nil, fmt.Errorf("export file: rotate_every %q is not a duration such as 1h", f.RotateEvery)
			}
			every = d
		}
		sink, err := export.NewFile(export.FileOptions{Path: f.Path, MaxBytes: int64(f.MaxSizeMB) << 20,
			MaxFiles: f.MaxFiles, RotateEvery: every})
		if err != nil {
			return nil, err
		}
		sinks = append(sinks, sink)
	}
	if sp := cfg.Splunk; sp.URL != "" {
		sink, err := export.NewSplunk(export.SplunkOptions{URL: sp.URL, Token: sp.Token, Index: sp.Index, CAFile: sp.CAFile})
		if err != nil {
			return nil, err
		}
		sinks = append(sinks, sink)
	}
	if len(sinks) == 0 {
		return nil, nil
	}
	e := export.New(export.Options{QueueRecords: cfg.QueueSize}, sinks...)
	s.AddObserver(func(kind string, at time.Time, record any) {
		switch kind { // honey-tokens are secrets, and their triggers already arrive as events
		case export.Event, export.Alert, export.Incident, export.Login:
			e.Export(kind, at, record)
		}
	})
	for _, sink := range sinks {
		log.Printf("[export] sending records to %s", sink.Name())
	}
	return e, nil
}

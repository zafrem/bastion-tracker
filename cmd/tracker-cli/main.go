// tracker-cli is the main entry point for Bastion-Tracker.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/zafrem/bastion-tracker/internal/alerts"
	"github.com/zafrem/bastion-tracker/internal/anomaly"
	grpcsrv "github.com/zafrem/bastion-tracker/internal/api/grpc"
	"github.com/zafrem/bastion-tracker/internal/api/rest"
	"github.com/zafrem/bastion-tracker/internal/audit"
	"github.com/zafrem/bastion-tracker/internal/bypass"
	"github.com/zafrem/bastion-tracker/internal/cli"
	"github.com/zafrem/bastion-tracker/internal/collector"
	"github.com/zafrem/bastion-tracker/internal/config"
	"github.com/zafrem/bastion-tracker/internal/demo"
	"github.com/zafrem/bastion-tracker/internal/events"
	"github.com/zafrem/bastion-tracker/internal/exceptions"
	"github.com/zafrem/bastion-tracker/internal/honeytoken"
	"github.com/zafrem/bastion-tracker/internal/hub"
	"github.com/zafrem/bastion-tracker/internal/incidents"
	"github.com/zafrem/bastion-tracker/internal/metrics"
	"github.com/zafrem/bastion-tracker/internal/models"
	"github.com/zafrem/bastion-tracker/internal/monitor"
	"github.com/zafrem/bastion-tracker/internal/notify"
	"github.com/zafrem/bastion-tracker/internal/processor"
	"github.com/zafrem/bastion-tracker/internal/store"
	"github.com/zafrem/bastion-tracker/internal/users"
	"github.com/zafrem/bastion-tracker/internal/validator"
)

func main() {
	root := cli.Root()

	for _, cmd := range root.Commands() {
		if cmd.Use == "server" {
			cmd.RunE = runServer
			break
		}
	}

	root.AddCommand(&cobra.Command{
		Use:   "demo-server",
		Short: "Start server and immediately run all demo scenarios",
		RunE:  runDemoServer,
	})

	excCmd := &cobra.Command{Use: "exceptions", Short: "Manage scoped-exception signing keys"}
	excCmd.AddCommand(&cobra.Command{
		Use:   "keygen",
		Short: "Generate an Ed25519 key pair for signing exceptions",
		RunE: func(cmd *cobra.Command, _ []string) error {
			priv, pub, err := exceptions.GenerateKeyPair()
			if err != nil {
				return err
			}
			fmt.Printf("# Tracker (secret; keep out of source control):\nTRACKER_EXCEPTIONS_SIGNING_KEY=%s\n\n", priv)
			fmt.Printf("# Modules (public; safe to share):\nBASTION_EXCEPTIONS_PUBLIC_KEY=%s\n", pub)
			return nil
		},
	})
	root.AddCommand(excCmd)

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

// expiryInterval is how often inactive traces are removed while no events arrive.
const expiryInterval = time.Minute

// retention converts storage.retention_days to a duration; 0 or less means no age limit.
func retention(days int) time.Duration {
	const century = 36500 // longer is no limit in practice, and much longer would overflow
	return time.Duration(max(0, min(days, century))) * 24 * time.Hour
}

// buildNotifiers constructs per-channel notifiers from configuration.
func buildNotifiers(cfg *config.AlertingConfig) map[string]notify.Notifier {
	notifiers := make(map[string]notify.Notifier)

	if cfg.Slack.WebhookURL != "" {
		notifiers["slack"] = &notify.SlackNotifier{WebhookURL: cfg.Slack.WebhookURL}
	}

	if cfg.Email.SMTPHost != "" && cfg.Email.From != "" && len(cfg.Email.To) > 0 {
		notifiers["email"] = &notify.EmailNotifier{
			SMTPHost: cfg.Email.SMTPHost,
			SMTPPort: cfg.Email.SMTPPort,
			From:     cfg.Email.From,
			To:       cfg.Email.To,
			Username: cfg.Email.Username,
			Password: cfg.Email.Password,
		}
	}

	if cfg.Webhook.URL != "" {
		notifiers["webhook"] = &notify.WebhookNotifier{URL: cfg.Webhook.URL}
	}

	return notifiers
}

func buildComponents(cfg *config.Config) (
	*store.Store,
	*hub.Hub,
	*processor.Processor,
	*demo.Engine,
	*alerts.Manager,
	*incidents.Manager,
	*honeytoken.Manager,
	*audit.Signer,
	*monitor.Manager,
	*anomaly.Detector,
) {
	s := store.New(cfg.Storage.MaxEventsMemory,
		store.WithTraceRetention(retention(cfg.Storage.RetentionDays), cfg.Storage.MaxTraces),
		store.WithRecordLimits(cfg.Storage.MaxAlerts, cfg.Storage.MaxIncidents))
	h := hub.New(cfg.Realtime.BufferSize)
	notifiers := buildNotifiers(&cfg.Alerting)
	al := alerts.New(cfg.Alerting.Rules, s, notifiers)
	inc := incidents.New(s)
	ht := honeytoken.New(s)
	ht.SeedDefaults()
	proc := processor.New(s, h, al, inc, ht)

	// Audit signer — always enabled; uses built-in demo key if no secret configured.
	signer := audit.New(cfg.Storage.AuditSecret)
	proc.SetSigner(signer)

	// Schema validator.
	val := validator.New()
	proc.SetValidator(val)

	if cfg.BypassMonitor.Enabled {
		bm := bypass.New(cfg.BypassMonitor.SensitiveLabels, proc)
		proc.SetBypassMonitor(bm)
	}

	// Pipeline monitor — observe/gate modes.
	mon := monitor.New(monitor.Config{
		Mode:                  monitor.Mode(cfg.Monitor.Mode),
		SessionRetentionHours: cfg.Monitor.SessionRetentionHours,
		CheckpointTimeoutSec:  cfg.Monitor.CheckpointTimeoutSec,
		AutoApproveOnTimeout:  cfg.Monitor.AutoApproveOnTimeout,
	})
	// Attach the observe hook: every processed event is forwarded to the monitor.
	proc.AddHook(func(ev models.BastionEvent) { mon.ObserveEvent(ev) })
	// Wire WebSocket broadcast so operators see live step/checkpoint pushes.
	mon.SetBroadcast(func(v any) {
		if msg, ok := v.(models.WSMessage); ok {
			h.Broadcast(msg)
		}
	})

	demoEng := demo.NewEngine(proc)
	demoEng.SetBroadcaster(h)

	// Anomaly detector — wired into the event processor as a hook.
	var anomalyDet *anomaly.Detector
	if cfg.Anomaly.Enabled {
		anomalyDet = anomaly.New(cfg.Anomaly, &anomalySink{proc: proc, hub: h})
		proc.AddHook(func(ev models.BastionEvent) { anomalyDet.Inspect(ev) })
	}

	return s, h, proc, demoEng, al, inc, ht, signer, mon, anomalyDet
}

// anomalySink converts a detected anomaly into a BastionEvent → incident + WebSocket push.
type anomalySink struct {
	proc *processor.Processor
	hub  *hub.Hub
}

func (a *anomalySink) OnAnomaly(ev models.AnomalyEvent) {
	// Broadcast immediately to the WebSocket dashboard.
	a.hub.Broadcast(models.WSMessage{Type: "anomaly", Payload: ev})
	// Synthesise a security event so the incident auto-creator fires.
	bastionEv := models.BastionEvent{
		Module:    "tracker",
		EventType: "anomaly_detected",
		Severity:  ev.Severity,
		Status:    "error",
		TenantID:  ev.TenantID,
		UserID:    ev.UserID,
		TraceID:   ev.TraceID,
		Data: map[string]any{
			"anomaly_id":  ev.AnomalyID,
			"pattern":     ev.Pattern,
			"description": ev.Description,
		},
	}
	go a.proc.Process(bastionEv)
}

func runServer(cmd *cobra.Command, args []string) error {
	cfgPath := cli.ServerConfigPath
	if cfgPath == "" {
		cfgPath = os.Getenv("CONFIG_PATH")
	}
	if cfgPath == "" {
		cfgPath = "./config/config.yaml"
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := cfg.ValidateSecurity(); err != nil {
		return fmt.Errorf("refusing to start: %w (or set dev_mode: true for local demos)", err)
	}
	if cfg.DevMode {
		log.Println("[security] dev_mode enabled: built-in keys/seed users allowed — do not use in production")
	}

	s, h, proc, demoEng, al, inc, ht, signer, mon, anomalyDet := buildComponents(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Saved records are put back first, before anything else observes the store (so that they are not exported
	// again) and before any event can arrive. Queued changes are saved after the last one.
	userMgr := users.New(cfg.Auth.Users)
	db, err := startDatabase(ctx, cfg.Storage, persisted{store: s, proc: proc, alerts: al, incidents: inc,
		tokens: ht, users: userMgr, anomaly: anomalyDet})
	if err != nil {
		return err
	}
	if db != nil {
		defer func() {
			flushCtx, done := context.WithTimeout(context.Background(), databaseFlushTimeout)
			defer done()
			if err := db.Close(flushCtx); err != nil {
				log.Printf("[database] %q", err.Error()) // #nosec G706 -- quoted
			}
		}()
		go db.Maintain(ctx, maintenanceInterval)
	}

	// Log export is set up before any event can arrive, and flushed after the last one.
	exporter, err := startExport(cfg.Export, s)
	if err != nil {
		return err
	}
	if exporter != nil {
		defer func() {
			flushCtx, done := context.WithTimeout(context.Background(), exportFlushTimeout)
			defer done()
			if err := exporter.Close(flushCtx); err != nil {
				log.Printf("[export] %q", err.Error()) // #nosec G706 -- quoted
			}
		}()
	}

	// NATS is optional. A server that is down is retried in the background; monitoring reports it meanwhile.
	var natsCollector *collector.NATSCollector
	if cfg.NATS.URL != "" {
		nc, nerr := collector.Connect(cfg.NATS.URL, cfg.NATS.Subjects, proc)
		if nerr != nil {
			log.Printf("[nats] invalid settings (%v); running without NATS event ingestion", nerr)
		} else {
			natsCollector = nc
		}
		// Tracker also publishes its own events (incident_created, honey_token_alert, lineage_completed).
		pub := events.New(cfg.NATS.URL)
		proc.SetPublisher(pub)
	}

	// Scoped exceptions: signed by Tracker, pushed to modules, which keep their
	// own persisted copy. Off unless a signing key is configured.
	excMgr, eerr := exceptions.NewManager(cfg.Exceptions.SigningKey, cfg.Exceptions.File, cfg.Exceptions.PreviousPublicKeys)
	if eerr != nil {
		return fmt.Errorf("exceptions: %w", eerr)
	}
	if excMgr.Enabled() {
		excMgr.Connect(cfg.NATS.URL)
		defer excMgr.Close()
		log.Printf("[exceptions] enabled; module public key: %s", excMgr.PublicKey()) // #nosec G706 -- this module's own public key, not request input
	}

	sources, restMonitoring := monitoring(cfg, s, mon, natsCollector, proc.Publisher(), excMgr)
	sources.Detectors = detectors(anomalyDet, proc.BypassMonitor())
	if exporter != nil {
		sources.Exports = exporter.Stats
	}
	if db != nil {
		sources.Database = db.Stats
		restMonitoring = append(restMonitoring, rest.WithDependency("database", db.Healthy))
	}
	metricsHandler := metrics.Handler(sources)
	restOpts := append(restMonitoring, rest.WithUsers(userMgr),
		rest.WithCORSOrigins(cfg.Server.CORSAllowedOrigins), rest.WithTrustProxy(cfg.Server.TrustProxy),
		rest.WithExceptions(excMgr), rest.WithMetricsHandler(metricsHandler))
	if !cfg.Metrics.ExposeOnREST {
		restOpts = append(restOpts, rest.WithoutMetricsEndpoint())
	}
	var metricsSrv *metrics.Server
	if cfg.Metrics.Enabled {
		if metricsSrv, err = metrics.Listen(fmt.Sprintf(":%d", cfg.Metrics.Port), metricsHandler); err != nil {
			return err
		}
	}

	restSrv := rest.New(s, h, proc, demoEng, al, inc, ht, &cfg.Auth, signer, mon, anomalyDet, cfg.Server.RESTPort, restOpts...)
	grpcSrv := grpcsrv.New(s, proc, h, cfg.Server.GRPCPort)
	grpcSrv.EnableAuth(&cfg.Auth)
	if !grpcSrv.AuthEnabled() {
		log.Printf("[grpc] WARNING: auth.enabled is false: the gRPC API (including schema reflection) accepts unauthenticated callers")
	}
	if err := grpcSrv.EnableTLS(cfg.Server.GRPCTLSCert, cfg.Server.GRPCTLSKey, cfg.Server.GRPCTLSClientCA); err != nil {
		return fmt.Errorf("gRPC TLS: %w", err)
	}
	if grpcSrv.TLSEnabled() {
		log.Printf("[grpc] TLS enabled (mutual TLS: %v)", cfg.Server.GRPCTLSClientCA != "") // #nosec G706 -- a boolean derived from operator config
	}

	go al.StartBackgroundTasks(ctx)
	go s.RunExpiry(ctx, expiryInterval)

	errCh := make(chan error, 3)
	go func() { errCh <- restSrv.Start(ctx) }()
	go func() { errCh <- grpcSrv.Start(ctx) }()
	if metricsSrv != nil {
		go func() { errCh <- metricsSrv.Serve(ctx) }()
	}

	authStatus := "disabled"
	if cfg.Auth.Enabled {
		authStatus = "enabled"
	}
	fmt.Printf("Bastion-Tracker v%s ready\n", cfg.Version)
	fmt.Printf("  REST/UI  → http://localhost:%d\n", cfg.Server.RESTPort)
	fmt.Printf("  gRPC     → localhost:%d\n", cfg.Server.GRPCPort)
	if metricsSrv != nil {
		fmt.Printf("  Metrics  → http://localhost:%d/metrics\n", cfg.Metrics.Port)
	}
	fmt.Printf("  Auth     → %s\n", authStatus)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		cancel()
		if natsCollector != nil {
			natsCollector.Close()
		}
		return err
	case <-sig:
		cancel()
		if natsCollector != nil {
			natsCollector.Close()
		}
		return nil
	}
}

// monitoring lists what the metrics report and what /v1/health checks. A NATS connection is reported whenever
// the configuration calls for it, so one that could not even be created shows as down rather than being absent.
func monitoring(cfg *config.Config, s *store.Store, mon *monitor.Manager, col *collector.NATSCollector,
	pub *events.Publisher, exc *exceptions.Manager) (metrics.Sources, []rest.Option) {
	src := metrics.Sources{Version: cfg.Version, Store: s.Stats, Monitor: mon.Stats}
	var opts []rest.Option
	if cfg.NATS.URL == "" {
		return src, opts
	}
	add := func(name string, stats func() metrics.NATSStats) {
		src.NATS = append(src.NATS, stats)
		opts = append(opts, rest.WithDependency(name, func() bool { return stats().Connected }))
	}
	add("nats_collector", col.Stats)
	add("nats_publisher", pub.Stats)
	if exc.Enabled() {
		add("nats_exceptions", exc.Stats)
	}
	return src, opts
}

// detectors lists the enabled detection rules whose history the metrics report.
func detectors(det *anomaly.Detector, bm *bypass.Monitor) []func() []metrics.DetectorStats {
	var out []func() []metrics.DetectorStats
	if det != nil {
		out = append(out, det.Stats)
	}
	if bm != nil {
		out = append(out, func() []metrics.DetectorStats { return []metrics.DetectorStats{bm.Stats()} })
	}
	return out
}

func runDemoServer(cmd *cobra.Command, args []string) error {
	cfg := config.Defaults()
	s, h, proc, demoEng, al, inc, ht, signer, mon, anomalyDet := buildComponents(cfg)

	restSrv := rest.New(s, h, proc, demoEng, al, inc, ht, &cfg.Auth, signer, mon, anomalyDet, cfg.Server.RESTPort,
		rest.WithCORSOrigins(cfg.Server.CORSAllowedOrigins), rest.WithTrustProxy(cfg.Server.TrustProxy))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go al.StartBackgroundTasks(ctx)
	go s.RunExpiry(ctx, expiryInterval)

	errCh := make(chan error, 1)
	go func() { errCh <- restSrv.Start(ctx) }()

	fmt.Printf("Bastion-Tracker demo-server ready → http://localhost:%d\n", cfg.Server.RESTPort)
	fmt.Println("Running all demo scenarios…")

	for _, sc := range demoEng.List() {
		if err := demoEng.Replay(sc.Name, 2.0); err != nil {
			log.Printf("scenario %s: %v", sc.Name, err)
		}
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-errCh:
		cancel()
		return err
	case <-sig:
		cancel()
		return nil
	}
}

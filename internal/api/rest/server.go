// Package rest provides the HTTP REST server for Bastion-Tracker.
package rest

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/zafrem/bastion-tracker/internal/alerts"
	"github.com/zafrem/bastion-tracker/internal/anomaly"
	"github.com/zafrem/bastion-tracker/internal/audit"
	"github.com/zafrem/bastion-tracker/internal/config"
	"github.com/zafrem/bastion-tracker/internal/demo"
	"github.com/zafrem/bastion-tracker/internal/exceptions"
	"github.com/zafrem/bastion-tracker/internal/honeytoken"
	"github.com/zafrem/bastion-tracker/internal/hub"
	"github.com/zafrem/bastion-tracker/internal/incidents"
	"github.com/zafrem/bastion-tracker/internal/metrics"
	"github.com/zafrem/bastion-tracker/internal/models"
	"github.com/zafrem/bastion-tracker/internal/monitor"
	"github.com/zafrem/bastion-tracker/internal/processor"
	"github.com/zafrem/bastion-tracker/internal/runbook"
	"github.com/zafrem/bastion-tracker/internal/store"
	"github.com/zafrem/bastion-tracker/internal/users"
)

//go:embed static
var staticFS embed.FS

// Server is the REST + UI HTTP server.
type Server struct {
	httpServer *http.Server
	port       int
	opts       options
}

type options struct {
	corsOrigins []string
	trustProxy  bool
	exceptions  *exceptions.Manager

	metrics      http.Handler
	noMetrics    bool
	dependencies []dependency
	users        *users.Manager
}

// Option customises the REST server.
type Option func(*options)

// WithCORSOrigins sets the browser origins allowed by CORS ("*" = any).
// With no origins, no CORS headers are sent.
func WithCORSOrigins(origins []string) Option {
	return func(o *options) { o.corsOrigins = origins }
}

// WithTrustProxy makes the server honour X-Forwarded-For / X-Real-IP.
func WithTrustProxy(trust bool) Option {
	return func(o *options) { o.trustProxy = trust }
}

// WithUsers shares a user manager with the caller, which may restore and save its users. Without it the server
// makes its own from the configuration.
func WithUsers(m *users.Manager) Option {
	return func(o *options) { o.users = m }
}

// WithExceptions enables the exception-management endpoints.
func WithExceptions(m *exceptions.Manager) Option {
	return func(o *options) { o.exceptions = m }
}

// clientIPMiddleware rewrites RemoteAddr from forwarding headers only when the
// deployment declares a trusted proxy; otherwise clients could spoof their IP.
func clientIPMiddleware(trustProxy bool) func(http.Handler) http.Handler {
	if trustProxy {
		return middleware.RealIP
	}
	return func(next http.Handler) http.Handler { return next }
}

// corsMiddleware echoes the request Origin only when it is allow-listed.
func corsMiddleware(allowed []string) func(http.Handler) http.Handler {
	allowAny := false
	set := make(map[string]bool, len(allowed))
	for _, o := range allowed {
		if o == "*" {
			allowAny = true
		}
		set[o] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			origin := req.Header.Get("Origin")
			if origin != "" && (allowAny || set[origin]) {
				if allowAny {
					w.Header().Set("Access-Control-Allow-Origin", "*")
				} else {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Add("Vary", "Origin")
				}
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
				if req.Method == http.MethodOptions {
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
			next.ServeHTTP(w, req)
		})
	}
}

// New constructs a Server with all routes wired up.
func New(
	s *store.Store,
	h *hub.Hub,
	proc *processor.Processor,
	demoEng *demo.Engine,
	al *alerts.Manager,
	inc *incidents.Manager,
	ht *honeytoken.Manager,
	authCfg *config.AuthConfig,
	signer *audit.Signer,
	mon *monitor.Manager,
	anomalyDet *anomaly.Detector,
	port int,
	opts ...Option,
) *Server {
	rec := demo.NewRecorder()
	proc.AddHook(rec.Record)

	// Runtime user store, seeded from the configured user list (nil-safe).
	var seedUsers []config.UserConfig
	if authCfg != nil {
		seedUsers = authCfg.Users
	}
	srv := &Server{port: port}
	for _, o := range opts {
		o(&srv.opts)
	}
	userMgr := srv.opts.users
	if userMgr == nil {
		userMgr = users.New(seedUsers)
	}

	hh := &handlers{
		store:     s,
		hub:       h,
		proc:      proc,
		demo:      demoEng,
		alerts:    al,
		incidents: inc,
		honey:     ht,
		authCfg:   authCfg,
		recorder:  rec,
		runbooks:  runbook.New(),
		signer:    signer,
		mon:       mon,
		anomaly:   anomalyDet,
		users:     userMgr,
	}
	hh.exceptions = srv.opts.exceptions
	hh.dependencies = srv.opts.dependencies
	if srv.opts.metrics == nil {
		src := metrics.Sources{Store: s.Stats}
		if mon != nil {
			src.Monitor = mon.Stats
		}
		srv.opts.metrics = metrics.Handler(src)
	}
	srv.httpServer = &http.Server{
		Addr:         fmt.Sprintf(":%d", port),
		Handler:      srv.routes(hh, h, authCfg),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Start periodic 30s dashboard summary push to all WebSocket clients.
	h.StartDashboardPush(srv, 30*time.Second, func() models.WSMessage {
		return models.WSMessage{Type: "dashboard_summary", Payload: s.DashboardSummary()}
	})

	return srv
}

// Done implements a minimal context-like interface so Hub.StartDashboardPush
// can stop when the server shuts down.
func (s *Server) Done() <-chan struct{} {
	ch := make(chan struct{})
	go func() {
		_ = s.httpServer.RegisterOnShutdown // best-effort
		// Channel stays open until process exits (PoC — no shutdown signalling needed).
	}()
	return ch
}

func (s *Server) routes(h *handlers, ws *hub.Hub, authCfg *config.AuthConfig) http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(clientIPMiddleware(s.opts.trustProxy))
	r.Use(middleware.Logger)
	r.Use(instrument)
	r.Use(middleware.Recoverer)
	r.Use(countPanics)
	r.Use(middleware.Timeout(10 * time.Second))

	// CORS: allow-list only (empty = no CORS headers).
	r.Use(corsMiddleware(s.opts.corsOrigins))

	// Public routes (no auth required).
	r.Get("/v1/health", h.Health)
	r.Get("/v1/health/live", h.Live)
	r.Get("/v1/health/ready", h.Ready)
	if !s.opts.noMetrics {
		r.Handle("/v1/metrics", s.opts.metrics)
	}
	r.Post("/v1/auth/login", h.Login)

	// Protected API — apply JWT middleware when auth is enabled.
	r.Group(func(r chi.Router) {
		if authCfg != nil && authCfg.Enabled {
			r.Use(jwtMiddleware(authCfg.JWTSecret))
		}

		// Events — viewer+
		r.Get("/v1/events", h.ListEvents)
		r.Get("/v1/events/search", h.SearchEvents)
		r.Get("/v1/events/{event_id}", h.GetEvent)

		// Events — operator+
		r.With(operatorOrOpen(authCfg)).Post("/v1/events", h.SubmitEvent)
		r.With(operatorOrOpen(authCfg)).Post("/v1/events/batch", h.SubmitBatch)

		// Traces — viewer+
		r.Get("/v1/traces", h.ListTraces)
		r.Get("/v1/traces/{trace_id}", h.GetTrace)
		r.Get("/v1/traces/{trace_id}/timeline", h.GetTraceTimeline)

		// Lineage — aliases + new query endpoints (SRS doc 22 §6.2 + MR-05-003)
		r.Get("/v1/lineage/{trace_id}", h.GetTrace)
		r.Get("/v1/lineage/{trace_id}/sources", h.GetLineageSources)
		r.Get("/v1/lineage/user/{user_id}", h.ListTracesByUser)
		r.Get("/v1/lineage/data/{data_ref}", h.LineageByDataRef)
		r.Get("/v1/lineage/audit", h.LineageAudit)

		// Auth refresh
		r.Post("/v1/auth/refresh", h.RefreshToken)

		// Dashboard — viewer+
		r.Get("/v1/dashboard/summary", h.DashboardSummary)
		r.Get("/v1/dashboard/pipeline-health", h.PipelineHealth)
		r.Get("/v1/dashboard/recent-activity", h.RecentActivity)
		r.With(operatorOrOpen(authCfg)).Get("/v1/dashboard/tenant/{tenant_id}", h.TenantDashboard)

		// Enhanced log browser — cursor pagination + export
		r.Get("/v1/events/page", h.ListEventsPaged)
		r.With(adminOrOpen(authCfg)).Get("/v1/events/export", h.ExportEvents)
		r.With(adminOrOpen(authCfg)).Get("/v1/auth/login-audit", h.LoginAudit)

		// User management — admin only
		r.With(adminOrOpen(authCfg)).Get("/v1/users", h.ListUsers)
		r.With(adminOrOpen(authCfg)).Post("/v1/users", h.CreateUser)
		r.With(adminOrOpen(authCfg)).Get("/v1/users/{name}", h.GetUser)
		r.With(adminOrOpen(authCfg)).Patch("/v1/users/{name}", h.UpdateUser)
		r.With(adminOrOpen(authCfg)).Delete("/v1/users/{name}", h.DeleteUser)

		// Exceptions — scoped exemptions pushed to modules. Admin only: they
		// weaken enforcement, so creating one is as sensitive as managing users.
		r.With(adminOrOpen(authCfg)).Get("/v1/exceptions", h.ListExceptions)
		r.With(adminOrOpen(authCfg)).Post("/v1/exceptions", h.CreateException)
		r.With(adminOrOpen(authCfg)).Post("/v1/exceptions/{id}/revoke", h.RevokeException)
		r.With(adminOrOpen(authCfg)).Get("/v1/exceptions/export", h.ExportExceptions)

		// Anomaly detection — viewer GET / operator POST
		r.Get("/v1/anomaly/baselines", h.AnomalyBaselines)
		r.Get("/v1/anomaly/events", h.AnomalyEvents)

		// Topology — viewer+
		r.Get("/v1/topology", h.Topology)
		r.Get("/v1/topology/health", h.TopologyHealth)
		r.Get("/v1/pipelines/stats", h.PipelineStats)

		// Security events — viewer+
		r.Get("/v1/security/events", h.GetSecurityEvents)

		// Incidents — viewer GET / operator POST
		r.Get("/v1/security/incidents", h.ListIncidents)
		r.With(operatorOrOpen(authCfg)).Post("/v1/security/incidents/{id}/resolve", h.ResolveIncident)

		// Alerts — viewer GET / operator POST
		r.Get("/v1/alerts", h.ListAlerts)
		r.With(operatorOrOpen(authCfg)).Post("/v1/alerts/{id}/acknowledge", h.AcknowledgeAlert)

		// Honey-tokens — viewer GET / operator write
		r.Get("/v1/honey-tokens", h.ListHoneyTokens)
		r.With(operatorOrOpen(authCfg)).Post("/v1/honey-tokens", h.CreateHoneyToken)
		r.With(operatorOrOpen(authCfg)).Delete("/v1/honey-tokens/{id}", h.DeleteHoneyToken)
		r.Get("/v1/honey-tokens/triggers", h.AllHoneyTokenTriggers) // SRS: all triggers across tokens
		r.Get("/v1/honey-tokens/{id}/triggers", h.HoneyTokenTriggers)

		// Alerts — resolve
		r.With(operatorOrOpen(authCfg)).Post("/v1/alerts/{id}/resolve", h.ResolveAlert)

		// Demo — operator+
		r.Get("/v1/demo/scenarios", h.ListScenarios)
		r.Get("/v1/demo/scenarios/{name}", h.GetScenario)
		r.With(operatorOrOpen(authCfg)).Post("/v1/demo/replay", h.ReplayScenario)
		r.With(operatorOrOpen(authCfg)).Post("/v1/demo/inject", h.InjectEvent)
		r.Get("/v1/demo/active", h.ActiveScenarios)
		r.With(operatorOrOpen(authCfg)).Post("/v1/demo/stop", h.StopScenario)

		// Recording — operator+
		r.With(operatorOrOpen(authCfg)).Post("/v1/demo/record/start", h.StartRecording)
		r.With(operatorOrOpen(authCfg)).Post("/v1/demo/record/stop", h.StopRecording)
		r.Get("/v1/demo/record/status", h.RecordingStatus)

		// Admin — admin only
		r.With(adminOrOpen(authCfg)).Post("/v1/config/reload", h.ReloadConfig)

		// Run books — viewer+
		r.Get("/v1/runbooks", h.ListRunBooks)
		r.Get("/v1/runbooks/{id}", h.GetRunBook)

		// Dead letter — operator+
		r.With(operatorOrOpen(authCfg)).Get("/v1/dead-letter", h.ListDeadLetters)

		// Audit verification — operator+
		r.With(operatorOrOpen(authCfg)).Get("/v1/audit/verify", h.VerifyAuditLog)

		// Pipeline Monitor — viewer GET / operator POST+DELETE
		r.Get("/v1/monitor/mode", h.MonitorGetMode)
		r.With(operatorOrOpen(authCfg)).Post("/v1/monitor/mode", h.MonitorSetMode)

		r.Get("/v1/monitor/sessions", h.MonitorListSessions)
		r.Get("/v1/monitor/sessions/{session_id}", h.MonitorGetSession)
		r.With(operatorOrOpen(authCfg)).Delete("/v1/monitor/sessions/{session_id}", h.MonitorDeleteSession)
		r.With(operatorOrOpen(authCfg)).Post("/v1/monitor/sessions/{session_id}/steps/{step_id}/annotate", h.MonitorAnnotateStep)

		r.Get("/v1/monitor/checkpoints", h.MonitorListCheckpoints)
		r.Get("/v1/monitor/checkpoints/{checkpoint_id}", h.MonitorGetCheckpoint)
		r.With(operatorOrOpen(authCfg)).Post("/v1/monitor/checkpoints/{checkpoint_id}/decide", h.MonitorDecideCheckpoint)
		r.With(operatorOrOpen(authCfg)).Post("/v1/monitor/checkpoints", h.MonitorCreateCheckpoint)
	})

	// WebSocket (public — auth enforced at application level if needed).
	r.Get("/ws/events", ws.ServeWS)

	// Embedded static UI. Strip the "static" embed prefix so the dashboard
	// (static/index.html) is served at "/" rather than "/static/".
	staticRoot, err := fs.Sub(staticFS, "static")
	if err != nil {
		// Embedded at build time; a failure here is a programmer error.
		panic(fmt.Sprintf("rest: embed static sub: %v", err))
	}
	fileServer := http.FileServer(http.FS(staticRoot))
	r.Handle("/*", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// Client-side routes (/launch, /login, /activity, ...) have no file on
		// disk; serve the SPA shell so deep links and reloads work. API and
		// WebSocket paths keep their normal 404 behaviour.
		name := strings.TrimPrefix(req.URL.Path, "/")
		if name != "" && !strings.HasPrefix(name, "v1/") && !strings.HasPrefix(name, "ws/") {
			if _, err := fs.Stat(staticRoot, name); err != nil {
				req2 := req.Clone(req.Context())
				req2.URL.Path = "/"
				fileServer.ServeHTTP(w, req2)
				return
			}
		}
		fileServer.ServeHTTP(w, req)
	}))

	return r
}

// operatorOrOpen applies requireMinRole("operator") only when auth is enabled.
func operatorOrOpen(authCfg *config.AuthConfig) func(http.Handler) http.Handler {
	if authCfg == nil || !authCfg.Enabled {
		return func(next http.Handler) http.Handler { return next }
	}
	return requireMinRole("operator")
}

// adminOrOpen applies requireMinRole("admin") only when auth is enabled.
func adminOrOpen(authCfg *config.AuthConfig) func(http.Handler) http.Handler {
	if authCfg == nil || !authCfg.Enabled {
		return func(next http.Handler) http.Handler { return next }
	}
	return requireMinRole("admin")
}

// Start begins serving; blocks until ctx is cancelled.
func (s *Server) Start(ctx context.Context) error {
	log.Printf("[rest] tracker listening on :%d", s.port)
	errCh := make(chan error, 1)
	go func() {
		if err := s.httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return s.httpServer.Shutdown(shut)
	}
}

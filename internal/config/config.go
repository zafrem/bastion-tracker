// Package config loads and provides Tracker configuration.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Version       string              `yaml:"version"`
	Server        ServerConfig        `yaml:"server"`
	NATS          NATSConfig          `yaml:"nats"`
	Storage       StorageConfig       `yaml:"storage"`
	Realtime      RealtimeConfig      `yaml:"realtime"`
	Alerting      AlertingConfig      `yaml:"alerting"`
	Demo          DemoConfig          `yaml:"demo"`
	Pipelines     PipelineConfig      `yaml:"pipelines"`
	Auth          AuthConfig          `yaml:"auth"`
	Logging       LoggingConfig       `yaml:"logging"`
	Metrics       MetricsConfig       `yaml:"metrics"`
	BypassMonitor BypassMonitorConfig `yaml:"bypass_monitor"`
	Monitor       MonitorConfig       `yaml:"monitor"`
	Anomaly       AnomalyConfig       `yaml:"anomaly"`
	Exceptions    ExceptionsConfig    `yaml:"exceptions"`
	Export        ExportConfig        `yaml:"export"`
	// DevMode skips ValidateSecurity so the demo runs with built-in keys and
	// seed users. Never enable in production.
	DevMode bool `yaml:"dev_mode"`
}

// ExceptionsConfig controls scoped exemptions that Tracker signs and pushes to
// modules. The feature is off unless a signing key is set.
type ExceptionsConfig struct {
	// SigningKey is a base64 Ed25519 private key (env TRACKER_EXCEPTIONS_SIGNING_KEY;
	// generate one with `tracker-cli exceptions keygen`). Modules get the public key.
	SigningKey string `yaml:"signing_key"`
	// File is where Tracker persists exceptions so they survive a restart.
	File string `yaml:"file"`
	// PreviousPublicKeys (comma-separated) lets Tracker still load state saved
	// under an earlier signing key after a rotation.
	PreviousPublicKeys string `yaml:"previous_public_keys"`
}

// ExportConfig sends events, alerts, incidents and login records to outside log destinations, such as a SIEM.
// Each destination is off until its path or URL is set. See docs/log-export.md.
type ExportConfig struct {
	File   ExportFileConfig   `yaml:"file"`
	Splunk ExportSplunkConfig `yaml:"splunk"`
	// QueueSize is the most records waiting for each destination (0 = 10000); further ones are dropped.
	QueueSize int `yaml:"queue_size"`
}

// ExportFileConfig writes JSON Lines to a file.
type ExportFileConfig struct {
	Path        string `yaml:"path"`
	MaxSizeMB   int    `yaml:"max_size_mb"`  // rotate at this size (0 = 100)
	MaxFiles    int    `yaml:"max_files"`    // rotated files kept (0 = 10)
	RotateEvery string `yaml:"rotate_every"` // also rotate by age, e.g. "1h" (empty = by size only)
}

// ExportSplunkConfig posts to a Splunk HTTP Event Collector.
type ExportSplunkConfig struct {
	URL    string `yaml:"url"`
	Token  string `yaml:"token"` // env TRACKER_SPLUNK_HEC_TOKEN
	Index  string `yaml:"index"`
	CAFile string `yaml:"ca_file"`
}

// AnomalyConfig controls the statistical and pattern-based anomaly detector.
type AnomalyConfig struct {
	Enabled bool `yaml:"enabled"`
	// Statistical baseline: flag events > SigmaThreshold standard deviations above mean.
	SigmaThreshold float64 `yaml:"sigma_threshold"` // default 3.0
	WindowHours    int     `yaml:"window_hours"`    // rolling window for baseline; default 1
	// Pattern rules
	HighFreqUserLimit   int    `yaml:"high_freq_user_limit"`  // requests/minute; default 30
	RepeatedBlockWindow string `yaml:"repeated_block_window"` // e.g. "5m"; default "5m"
	RepeatedBlockCount  int    `yaml:"repeated_block_count"`  // blocks in window; default 3
	// Active hours: outside these hours, access is flagged (24h clock, per-tenant override TBD)
	ActiveHoursStart int `yaml:"active_hours_start"` // 0–23; default 0 (disabled)
	ActiveHoursEnd   int `yaml:"active_hours_end"`   // 0–23; default 0 (disabled)
}

// MonitorConfig controls the pipeline monitoring / human-in-the-loop mode.
type MonitorConfig struct {
	// Mode is the initial monitoring mode: "off" (default), "observe", or "gate".
	// Can be changed at runtime via POST /v1/monitor/mode.
	Mode string `yaml:"mode"`
	// SessionRetentionHours is how long completed sessions are kept in memory (default 24).
	SessionRetentionHours int `yaml:"session_retention_hours"`
	// CheckpointTimeoutSec is how long a gate checkpoint waits for a human decision
	// before timing out (default 300 seconds = 5 minutes).
	CheckpointTimeoutSec int `yaml:"checkpoint_timeout_sec"`
	// AutoApproveOnTimeout: when true a timed-out checkpoint is treated as approved.
	// Default false (fail-safe: timeout = reject).
	AutoApproveOnTimeout bool `yaml:"auto_approve_on_timeout"`
}

// BypassMonitorConfig controls pipeline bypass anomaly detection.
type BypassMonitorConfig struct {
	Enabled         bool     `yaml:"enabled"`
	SensitiveLabels []string `yaml:"sensitive_labels"`
}

type ServerConfig struct {
	RESTPort      int `yaml:"rest_port"`
	GRPCPort      int `yaml:"grpc_port"`
	WebSocketPort int `yaml:"websocket_port"`
	UIPort        int `yaml:"ui_port"`
	// CORSAllowedOrigins lists browser origins allowed to call the REST API.
	// Empty (default) sends no CORS headers; "*" allows any origin.
	CORSAllowedOrigins []string `yaml:"cors_allowed_origins"`
	// TrustProxy honours X-Forwarded-For / X-Real-IP for the client address.
	// Enable only when Tracker sits behind a proxy that sets them.
	TrustProxy bool `yaml:"trust_proxy"`

	// gRPC TLS. Set grpc_tls_cert and grpc_tls_key (PEM files) to serve gRPC over TLS; the files are
	// re-read when they change, so rotation needs no restart. grpc_tls_client_ca additionally requires
	// clients to present a certificate signed by it (mutual TLS). All empty = plaintext.
	GRPCTLSCert     string `yaml:"grpc_tls_cert"`
	GRPCTLSKey      string `yaml:"grpc_tls_key"`
	GRPCTLSClientCA string `yaml:"grpc_tls_client_ca"`
}

type NATSConfig struct {
	URL        string   `yaml:"url"`
	Subjects   []string `yaml:"subjects"`
	MaxPending int      `yaml:"max_pending"`
}

type StorageConfig struct {
	// SQLitePath saves records to this file, so that they survive a restart (empty = memory only; env
	// TRACKER_SQLITE_PATH).
	SQLitePath string `yaml:"sqlite_path"`
	// BackupDir receives a daily copy of the database (empty = no backups).
	BackupDir string `yaml:"backup_dir"`
	// RecordRetentionDays is how long the database keeps resolved alerts and incidents, honey-token triggers and
	// logins (0 = forever). RetentionDays covers events.
	RecordRetentionDays int `yaml:"record_retention_days"`
	// RetentionDays removes a trace, with its lineage, once it has been inactive this long, and removes events from
	// the database once they are this old (0 = no age limit).
	RetentionDays int `yaml:"retention_days"`
	// MaxTraces is the most traces held in memory; the longest-inactive one makes room (0 = 50000).
	MaxTraces       int `yaml:"max_traces_memory"`
	MaxEventsMemory int `yaml:"max_events_memory"`
	// MaxAlerts and MaxIncidents are the most held in memory; resolved ones, then the least severe, make room
	// (0 = 10000).
	MaxAlerts    int    `yaml:"max_alerts_memory"`
	MaxIncidents int    `yaml:"max_incidents_memory"`
	AuditSecret  string `yaml:"audit_secret"` // HMAC key for event signing (>=32 bytes; env TRACKER_AUDIT_SECRET); required unless dev_mode
}

type RealtimeConfig struct {
	MaxConnections    int    `yaml:"max_connections"`
	HeartbeatInterval string `yaml:"heartbeat_interval"`
	BufferSize        int    `yaml:"buffer_size"`
}

type AlertRule struct {
	Name             string   `yaml:"name"`
	Condition        string   `yaml:"condition"`
	Severity         string   `yaml:"severity"`
	Channels         []string `yaml:"channels"`           // slack, email, webhook
	EscalateAfter    string   `yaml:"escalate_after"`     // e.g. "15m"
	AutoResolveAfter string   `yaml:"auto_resolve_after"` // e.g. "1h"
}

// Condition format:
//   module.event_type   – exact match
//   *.event_type        – any module
//   module.*            – any event from module
//   severity:<level>    – any event at this severity (info/warning/error/critical)
//   status:<status>     – any event with this status (passed/blocked/error)
//   detection:honey_token – any module reporting that a honey-token was touched
//   bare_event_type     – match event_type regardless of module

type AlertingConfig struct {
	Enabled bool          `yaml:"enabled"`
	Rules   []AlertRule   `yaml:"rules"`
	Slack   SlackConfig   `yaml:"slack"`
	Email   EmailConfig   `yaml:"email"`
	Webhook WebhookConfig `yaml:"webhook"`
}

type SlackConfig struct {
	WebhookURL string `yaml:"webhook_url"`
}

type EmailConfig struct {
	SMTPHost string   `yaml:"smtp_host"`
	SMTPPort int      `yaml:"smtp_port"`
	From     string   `yaml:"from"`
	To       []string `yaml:"to"`
	Username string   `yaml:"username"`
	Password string   `yaml:"password"`
}

type WebhookConfig struct {
	URL string `yaml:"url"`
}

// AuthConfig controls JWT authentication for the REST API.
type AuthConfig struct {
	Enabled       bool         `yaml:"enabled"`
	JWTSecret     string       `yaml:"jwt_secret"`
	JWTExpiry     string       `yaml:"jwt_expiry"`     // e.g. "24h"
	RefreshExpiry string       `yaml:"refresh_expiry"` // e.g. "168h" (7 days); default = JWTExpiry
	RequireBcrypt bool         `yaml:"require_bcrypt"` // reject plaintext passwords when true
	Users         []UserConfig `yaml:"users"`
}

// UserConfig represents a single API user with a role.
// Password may be a plain-text string (PoC) or a bcrypt hash ($2a$...).
type UserConfig struct {
	Name     string `yaml:"name"`
	Password string `yaml:"password"`
	Role     string `yaml:"role"` // admin, operator, viewer
}

type DemoConfig struct {
	Enabled       bool    `yaml:"enabled"`
	ScenariosPath string  `yaml:"scenarios_path"`
	DefaultSpeed  float64 `yaml:"default_speed"`
}

type PipelineConfig struct {
	Full    []string `yaml:"full"`
	Lite    []string `yaml:"lite"`
	Minimal []string `yaml:"minimal"`
}

type LoggingConfig struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// MetricsConfig controls the Prometheus metrics endpoints.
type MetricsConfig struct {
	// Enabled starts a dedicated, unauthenticated listener serving /metrics on Port.
	Enabled bool `yaml:"enabled"`
	Port    int  `yaml:"port"`
	// ExposeOnREST also serves /v1/metrics on the REST port, where it is public even when auth is enabled.
	ExposeOnREST bool `yaml:"expose_on_rest"`
}

// Defaults returns a usable configuration for standalone/PoC mode.
func Defaults() *Config {
	return &Config{
		Version: "3.0",
		Server: ServerConfig{
			RESTPort:      8080,
			GRPCPort:      9090,
			WebSocketPort: 8081,
			UIPort:        3000,
		},
		NATS: NATSConfig{
			URL:        "nats://localhost:4222",
			Subjects:   []string{"bastion.events.>"},
			MaxPending: 100000,
		},
		Storage: StorageConfig{
			RetentionDays:       30,
			RecordRetentionDays: 365,
			MaxTraces:           50000,
			MaxEventsMemory:     10000,
			MaxAlerts:           10000,
			MaxIncidents:        10000,
		},
		Realtime: RealtimeConfig{
			MaxConnections:    1000,
			HeartbeatInterval: "30s",
			BufferSize:        1000,
		},
		Alerting: AlertingConfig{
			Enabled: true,
			Rules: []AlertRule{
				{Name: "honey_token_triggered", Condition: "detection:honey_token", Severity: "critical"},
				{Name: "prompt_injection_blocked", Condition: "sentinel.injection_blocked", Severity: "critical"},
				{Name: "prompt_injection_detected", Condition: "sentinel.injection_detected", Severity: "warning"},
				{Name: "cross_tenant_attempt", Condition: "vault.cross_tenant_attempt", Severity: "warning"},
				// No module reports degradation yet: only the demo raises this one.
				{Name: "module_degraded", Condition: "system.module_degraded", Severity: "warning"},
				{Name: "any_critical_event", Condition: "severity:critical", Severity: "critical"},
			},
		},
		Demo: DemoConfig{
			Enabled:       true,
			ScenariosPath: "./scenarios",
			DefaultSpeed:  1.0,
		},
		Pipelines: PipelineConfig{
			Full:    []string{"sentinel", "vault", "navigator", "anchor", "llm"},
			Lite:    []string{"sentinel", "navigator", "anchor", "llm"},
			Minimal: []string{"sentinel", "navigator", "llm"},
		},
		Auth: AuthConfig{
			Enabled:       false, // off by default; enable in config.yaml
			JWTSecret:     "",    // required when auth is enabled (>=32 bytes; env TRACKER_JWT_SECRET)
			JWTExpiry:     "8h",
			RefreshExpiry: "168h",
			RequireBcrypt: false, // flip to true in production
			Users: []UserConfig{
				{Name: "admin", Password: "admin", Role: "admin"},
				{Name: "ops", Password: "ops", Role: "operator"},
				{Name: "viewer", Password: "viewer", Role: "viewer"},
			},
		},
		Anomaly: AnomalyConfig{
			Enabled:             true,
			SigmaThreshold:      3.0,
			WindowHours:         1,
			HighFreqUserLimit:   30,
			RepeatedBlockWindow: "5m",
			RepeatedBlockCount:  3,
		},
		Logging: LoggingConfig{Level: "info", Format: "json"},
		Metrics: MetricsConfig{Enabled: true, Port: 9091, ExposeOnREST: true},
		BypassMonitor: BypassMonitorConfig{
			Enabled:         true,
			SensitiveLabels: []string{"pii", "sensitive", "confidential", "restricted"},
		},
		Monitor: MonitorConfig{
			Mode:                  "off",
			SessionRetentionHours: 24,
			CheckpointTimeoutSec:  300,
			AutoApproveOnTimeout:  false,
		},
	}
}

// Load reads a YAML config file, falling back to defaults for missing fields.
// TRACKER_AUDIT_SECRET, TRACKER_JWT_SECRET, TRACKER_REST_PORT, and
// TRACKER_GRPC_PORT override the corresponding keys.
func Load(path string) (*Config, error) {
	cfg := Defaults()
	if data, err := os.ReadFile(path); err == nil { // #nosec G304 -- path comes from operator config or CLI, not request input
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return cfg, err
		}
	}
	if v := os.Getenv("TRACKER_AUDIT_SECRET"); v != "" {
		cfg.Storage.AuditSecret = v
	}
	if v := os.Getenv("TRACKER_SQLITE_PATH"); v != "" {
		cfg.Storage.SQLitePath = v
	}
	if v := os.Getenv("TRACKER_EXCEPTIONS_SIGNING_KEY"); v != "" {
		cfg.Exceptions.SigningKey = v
	}
	if v := os.Getenv("TRACKER_SPLUNK_HEC_TOKEN"); v != "" {
		cfg.Export.Splunk.Token = v
	}
	if v := os.Getenv("TRACKER_JWT_SECRET"); v != "" {
		cfg.Auth.JWTSecret = v
	}
	if v := os.Getenv("TRACKER_REST_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil && p > 0 {
			cfg.Server.RESTPort = p
		}
	}
	if v := os.Getenv("TRACKER_GRPC_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil && p > 0 {
			cfg.Server.GRPCPort = p
		}
	}
	return cfg, nil
}

const minSecretLen = 32

// ValidateSecurity refuses insecure configurations: a missing or weak audit
// HMAC key (which would make the audit log forgeable), and, when auth is on,
// a missing/placeholder JWT secret or plaintext user passwords. dev_mode skips it.
func (c *Config) ValidateSecurity() error {
	if c.DevMode {
		return nil
	}
	if len(c.Storage.AuditSecret) < minSecretLen {
		return fmt.Errorf("storage.audit_secret must be set to at least %d bytes (env TRACKER_AUDIT_SECRET); without it audit signatures use a public key and are forgeable", minSecretLen)
	}
	if !c.Auth.Enabled {
		return nil
	}
	if s := c.Auth.JWTSecret; len(s) < minSecretLen || s == "change-me-in-production" {
		return fmt.Errorf("auth.jwt_secret must be a unique value of at least %d bytes (env TRACKER_JWT_SECRET)", minSecretLen)
	}
	for _, u := range c.Auth.Users {
		if !strings.HasPrefix(u.Password, "$2") {
			return fmt.Errorf("auth.users[%q]: password must be a bcrypt hash when auth is enabled", u.Name)
		}
	}
	return nil
}

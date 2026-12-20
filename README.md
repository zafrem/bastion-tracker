# Bastion-Tracker (Module D)

## Overview
**Bastion-Tracker** is the central observability and governance module for the Bastion-RAG framework. It provides real-time visualization of request flows, signed audit records, alerting, and honey-token intrusion detection.

Tracker acts as the "control center" for the entire RAG pipeline, allowing operators to monitor system health and security events across all modules (Sentinel, Vault, Navigator, Anchor).

## Key Features
- **Real-time Flow Visualization:** Live streaming of requests moving through the Bastion-RAG modules via WebSocket.
- **System Topology:** Module health and connectivity derived from recent event windows.
- **Audit Logging:** Security events with an HMAC signature and configurable retention; optionally saved in SQLite.
- **SIEM Export:** JSON Lines file and Splunk HTTP Event Collector.
- **Monitoring:** Prometheus metrics, alert rules, Alertmanager routing and a Grafana dashboard.
- **Data Lineage Tracking:** Trace how data flows through the pipeline, queryable by `trace_id`, `user_id`, or audit scope.
- **Honey-token Detection:** Monitoring of decoy data; access triggers high-severity alerts.
- **Pipeline Variation Tracking:** Visualizes different pipeline paths (Full, Lite, Minimal) based on configuration.
- **Alerting & Incidents:** Rule-based alerts (honey-token, prompt injection, cross-tenant, module degradation) with incident management.
- **Operations Dashboard:** Centralized view for SRE/Ops teams with metrics and incident alerts.

## Architecture
- **Event Collector:** Receives events from all modules via NATS (primary) or gRPC/REST (fallback).
- **Trace Aggregator:** Correlates spans into end-to-end request traces.
- **WebSocket Hub:** Pushes live events to connected clients for real-time monitoring.
- **Storage Engine:** Bounded in-memory stores that serve every read, with an optional SQLite file behind them.
- **Metrics:** Prometheus-compatible metrics endpoint.
- **Web UI ("Control Center"):** A single self-contained `index.html` (Vanilla JS/CSS/SVG, zero dependencies) embedded into the Go binary via `go:embed` and served directly by the REST server — no separate Node/React build step.

```
  [Bastion-RAG Modules (A, B, C, E)]
             |
             v  (NATS / gRPC / REST)
      [Event Collector]
             |
      [Trace Aggregator] ----> [Memory] ----> [SQLite file, optional]
             |                    |
             |                    +----------> [JSON Lines file / Splunk, optional]
      [WebSocket Hub]    ----> [Prometheus / Metrics]
             |
             v
      [Web UI (Vanilla JS)]
```

## Getting Started
### Prerequisites
- Go 1.26+
- NATS Server (optional; gRPC/REST fallback available)

### Build
```bash
# Build the CLI/server binary to bin/tracker-cli
make build
# or directly:
go build -o bin/tracker-cli ./cmd/tracker-cli
```

### Run
The server refuses to start without an audit-signing key (`storage.audit_secret`, at least 32 bytes). Set it with an environment variable:

```bash
export TRACKER_AUDIT_SECRET=$(openssl rand -hex 32)
```

`make demo` (the `demo-server` command) is for local demos only and does not need it.

```bash
make run            # start the REST + gRPC + WebSocket server
make demo           # start the server and run all demo scenarios
make stream         # tail live events from the WebSocket
make generate       # generate synthetic event traffic
```

### CLI Commands
The `tracker-cli` binary exposes the following commands:

| Command | Description |
|---------|-------------|
| `server` | Start the Tracker REST + gRPC server |
| `demo-server` | Start the server and immediately run all demo scenarios |
| `stream` | Stream live events from the Tracker WebSocket |
| `traces` | List recent request traces |
| `trace <trace_id>` | Show detail for a single trace |
| `lineage <trace_id\|user:<user_id>\|audit>` | Query data lineage (SRS doc 22) |
| `security incidents` | List open incidents |
| `security alerts` | List firing alerts |
| `demo list` | List available demo scenarios |
| `demo replay <scenario-name>` | Replay a demo scenario |
| `inject` | Inject a synthetic event |
| `generate` | Generate synthetic event traffic |

### Configuration
Default ports (see [`config/config.yaml`](config/config.yaml)):

| Service | Port |
|---------|------|
| REST API + Web UI | 8080 |
| gRPC | 9090 |
| WebSocket (`/ws/events`) | 8080, the REST port |
| Metrics (Prometheus) | 9091 |

The embedded dashboard is served by the REST server at http://localhost:8080/.
(`config.yaml` also defines `websocket_port: 8081` and `ui_port: 3000`; both are unused — the WebSocket and the UI
run on `server.rest_port`.) Sentinel's default ports are also 8080 and 9090: on one machine, move Tracker with
`TRACKER_REST_PORT` and `TRACKER_GRPC_PORT`.

Storage is in memory by default. Set `storage.sqlite_path` to keep records across restarts
([docs/persistence.md](docs/persistence.md)).

#### What Tracker accepts and acts on

- `event_type` and `module` are required; `severity` is `info`, `warning`, `error` or `critical`.
- `status` is any single word (letters, digits, underscores; at most 32), stored in lower case. Rejected events are
  listed at `/v1/dead-letter`.
- Every `honey_token_*` event counts as a detection except `honey_token_created`, `honey_token_injected` and
  `honey_token_alert`.
- Tracker's own reports (`incident_created`, `honey_token_alert`, `lineage_completed` from module `tracker`) come
  back to it over NATS. They are recorded and shown, but not added to traces or run through detection and alerting.

#### Alert rules

A rule's `condition` is `module.event_type` (either side may be `*`), a bare event type, `severity:<level>`,
`status:<word>`, or `detection:honey_token`. The shipped rules cover blocked and flagged prompt injections,
honey-token detections from any module and cross-tenant attempts; `module_degraded` is raised only by the demo.
If you copied an earlier configuration, update it: `security.honey_token_triggered` and
`sentinel.prompt_injection_detected` match nothing the modules send.

#### Trace retention

| Setting | Default | Notes |
|---|---|---|
| `storage.max_traces_memory` | `50000` | Most traces held. When full, the one inactive longest is removed |
| `storage.retention_days` | `30` | A trace is removed after this long without activity (`0` = no age limit) |

A trace and its lineage are removed together; both are then gone from the API (`404`, or `found: false`). Age is
measured from when Tracker last received something for the trace, not from event timestamps. One trace keeps at
most 500 spans and 500 lineage entries; the rest are counted in `dropped_spans`, and the trace's status and
duration are still updated. With steady traffic the count limit is usually reached long before the age limit.

#### Alerts, incidents and honey-token triggers

| Setting | Default | Notes |
|---|---|---|
| `storage.max_alerts_memory` | `10000` | Most alerts held |
| `storage.max_incidents_memory` | `10000` | Most incidents held |

When a limit is reached, resolved records are removed first, longest-resolved first; then the oldest of the least
severe (`info`, `warning`, `error`, `critical`). A new one less severe than everything held is not kept, though
its notifications are still sent. Removed alerts and incidents return `404`. Lists are newest first. Dropped
records are counted in `tracker_store_records_evicted_total`; the alert `TrackerUnresolvedRecordsEvicted` fires
for unresolved ones. In memory there is no age limit for these records.

Each honey-token keeps its first 100 and latest 900 triggers; `trigger_count` counts all of them. Long text from
events is cut: names and IDs to 256 bytes, titles and descriptions to 1 KiB, incident notes to 8 KiB.

#### Detector history

The anomaly and bypass rules remember a limited amount, at a cost per event that does not grow with traffic:

| Rule | Remembers at most |
|---|---|
| Rate spike | 1,000 module and event-type pairs, counted per minute |
| High-frequency user, repeated block | 100,000 users each; 10,000 events per user and 1,000,000 per rule |
| Honey-token across modules | 10,000 traces for 10 minutes, 16 modules each |
| Pipeline downgrade | 10,000 tenants, counted per minute for the last hour |

Beyond a limit the least recently seen entry is forgotten (`tracker_detector_history_evicted_total`, alert
`TrackerDetectorHistoryEvicted`), so its next events are judged without their past. The rate-spike and downgrade
rules count by the minute and leave out the oldest, partial minute. A user's count stops at 10,000. The downgrade
rule treats a timestamp in the future as now.

#### Security settings

| Setting | Default | Notes |
|---|---|---|
| `storage.audit_secret` / `TRACKER_AUDIT_SECRET` | none | **Required**, at least 32 bytes. Each event is HMAC-signed with it (ID, time, module, type, tenant, severity and status; not the user or the data, and deletions are not detected). The former built-in key is gone because signatures made with a public key are forgeable |
| `auth.enabled` | `false` | When true, `auth.jwt_secret` / `TRACKER_JWT_SECRET` (at least 32 bytes) is required, and every `auth.users` password must be a bcrypt hash |
| `server.cors_allowed_origins` | `[]` | CORS allowlist; empty sends no CORS headers; `"*"` allows any origin |
| `server.trust_proxy` | `false` | Honour `X-Forwarded-For` / `X-Real-IP` only when behind a trusted proxy |
| `dev_mode` | `false` | Skips the startup checks above. Local demos only |
| `metrics.enabled` / `metrics.port` | `true` / `9091` | Dedicated `/metrics` listener. Unauthenticated: expose it to the monitoring network only |
| `metrics.expose_on_rest` | `true` (shipped config: `false`) | Also serve `/v1/metrics` on the REST port, which needs no token even when auth is on |
| `server.grpc_tls_cert` / `server.grpc_tls_key` | none | PEM files: serve the gRPC port over TLS (set together; re-read on change, so rotation needs no restart). Unreadable or mismatched files refuse to start |
| `server.grpc_tls_client_ca` | none | PEM CA bundle: require client certificates (mutual TLS) |

### Monitoring

Prometheus metrics on port 9091, real health checks, alert rules, Alertmanager routing and a Grafana dashboard:

```bash
docker compose --profile monitoring up -d --build
```

Alerts are not delivered anywhere until you configure a receiver. See [monitoring/README.md](monitoring/README.md).

### Keeping records across restarts

Set `storage.sqlite_path` (or `TRACKER_SQLITE_PATH`) to save events, alerts, incidents, honey-tokens, logins and
user changes in a SQLite file, with optional daily backups. It is off by default and needs no database server. See
[docs/persistence.md](docs/persistence.md).

### Log export (SIEM)

Events, alerts, incidents and login records can be written to a JSON Lines file (for Snowflake, or any log
collector) and posted to Splunk's HTTP Event Collector. Both are off by default. See
[docs/log-export.md](docs/log-export.md).

## Documentation
- [Monitoring](monitoring/README.md)
- [Log export (SIEM)](docs/log-export.md)
- [Saving records (SQLite)](docs/persistence.md)
- [Design Document](DESIGN.md)
- [SRS Document (v3)](docs/14_module_tracker_srs_v3.md)

**Technical deep-dives (code-based):**
- [Lineage Tracking](docs/lineage-tracking.md)
- [Honey-Token Injection](docs/honey-token-injection.md)
- [Management Features](docs/management-features.md)

## License
Apache License 2.0

---

References: [Data Lineage Tracking](https://codeforlife.dev/bastion-rag-5-tracker-data-lineage-tracking/) ([KO](https://codeforlife.dev/bastion-rag-5-tracker-%eb%8d%b0%ec%9d%b4%ed%84%b0-%eb%a6%ac%eb%8b%88%ec%a7%80-%ec%b6%94%ec%a0%81/)) · [Honey-Token Injection](https://codeforlife.dev/bastion-rag-5-tracker-honey-token-injection/) ([KO](https://codeforlife.dev/bastion-rag-5-tracker-honey-token-%ec%a3%bc%ec%9e%85/)) · [Bastion-RAG](https://codeforlife.dev/bastion-project-security-rag/) · [codeforlife.dev](https://codeforlife.dev/)

package metrics

import (
	"runtime"
	"runtime/debug"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// StoreStats describes what the in-memory store holds.
type StoreStats struct {
	Events        int // events in the ring buffer
	EventCapacity int
	EventsWritten int // since start
	Traces        int
	LineageTraces int

	TraceCapacity         int               // most traces held at once
	TracesExpired         int               // removed for age, since start
	TracesEvictedForSpace int               // removed to stay within capacity, since start
	SpansDropped          int               // not stored because their trace was full, since start
	LineageDropped        int               // likewise for lineage entries
	Incidents             map[string]int    // status → count
	Alerts                map[[2]string]int // {status, severity} → count

	IncidentCapacity, AlertCapacity int
	// Removed, or never kept, because the limit was reached; since start.
	IncidentsEvictedResolved, IncidentsEvictedUnresolved int
	AlertsEvictedResolved, AlertsEvictedUnresolved       int
	TriggersEvicted                                      int
}

// MonitorStats describes the pipeline monitor.
type MonitorStats struct {
	Sessions            int
	PendingCheckpoints  int
	OldestPendingWaited time.Duration
}

// DetectorStats describes the history one detection rule holds.
type DetectorStats struct {
	Detector string // which rule
	Keys     int    // users, tenants, traces or event kinds remembered
	Capacity int
	Evicted  int // keys forgotten to make room, since start
}

// NATSStats describes one NATS connection.
type NATSStats struct {
	Client     string // what the connection is for, e.g. "collector"
	Connected  bool
	Reconnects uint64
	Received   uint64
	Dropped    uint64 // messages discarded because a subscription fell behind
	Pending    int    // messages waiting to be processed
}

// ExportStats describes delivery to one log destination.
type ExportStats struct {
	Sink     string
	Queued   int    // records waiting to be sent
	Sent     uint64 // records delivered, since start
	Dropped  uint64 // records discarded because the queue was full or Tracker stopped
	Rejected uint64 // records the destination would not accept
	Failures uint64 // failed send attempts
}

// DatabaseStats describes saving to the database.
type DatabaseStats struct {
	Pending    int    // changes waiting to be saved
	Saved      uint64 // changes saved, since start
	Dropped    uint64 // changes lost because the queue was full or Tracker stopped
	Failures   uint64 // failed writes
	SizeBytes  int64
	Backups    bool      // whether backups are configured
	LastBackup time.Time // zero if there is none
}

// Sources provides current state. Nil entries are skipped.
type Sources struct {
	Version string
	Store   func() StoreStats
	Monitor func() MonitorStats
	NATS    []func() NATSStats

	Detectors []func() []DetectorStats
	Exports   func() []ExportStats
	Database  func() DatabaseStats
}

var (
	buildInfo   = desc("tracker_build_info", "Always 1; the labels identify the running build.", "version", "revision", "goversion")
	storeEvents = desc("tracker_store_events", "Events held in the in-memory ring buffer.")
	storeCap    = desc("tracker_store_event_capacity", "Size of the event ring buffer.")
	storeTotal  = desc("tracker_store_events_written_total", "Events written to the store since start.")
	storeTraces = desc("tracker_store_traces", "Traces held in memory.")
	storeLine   = desc("tracker_store_lineage_traces", "Traces with chunk lineage held in memory.")
	traceCap    = desc("tracker_store_trace_capacity", "Most traces held at once.")
	traceGone   = desc("tracker_store_traces_evicted_total", "Traces removed from memory, by reason: age or capacity.", "reason")
	traceCut    = desc("tracker_store_trace_items_dropped_total", "Spans and lineage entries not stored because their trace was full.", "kind")
	incidents   = desc("tracker_incidents", "Incidents held, by status.", "status")
	alertsByS   = desc("tracker_alerts", "Alerts held, by status and severity.", "status", "severity")
	activeAl    = desc("tracker_active_alerts", "Alerts that are firing: not yet acknowledged or resolved.")
	monSessions = desc("tracker_monitor_sessions", "Pipeline monitor sessions held in memory.")
	monPending  = desc("tracker_monitor_pending_checkpoints", "Gate-mode checkpoints waiting for a decision.")
	monOldest   = desc("tracker_monitor_oldest_pending_checkpoint_seconds", "How long the oldest pending checkpoint has waited.")
	recordCap   = desc("tracker_store_record_capacity", "Most alerts or incidents held.", "kind")
	recordGone  = desc("tracker_store_records_evicted_total", "Alerts and incidents removed or not kept because the limit was reached, by state.", "kind", "state")
	triggerGone = desc("tracker_store_honey_triggers_evicted_total", "Older honey-token triggers discarded to keep the first and latest.")
	detKeys     = desc("tracker_detector_history_keys", "Keys a detection rule remembers.", "detector")
	detCap      = desc("tracker_detector_history_capacity", "Most keys a detection rule remembers.", "detector")
	detGone     = desc("tracker_detector_history_evicted_total", "Keys a detection rule forgot to make room.", "detector")
	expRecords  = desc("tracker_export_records_total", "Records for a log destination, by result: sent, dropped or rejected.", "sink", "result")
	expFailures = desc("tracker_export_failures_total", "Failed attempts to send to a log destination.", "sink")
	expQueue    = desc("tracker_export_queue_records", "Records waiting to be sent to a log destination.", "sink")
	dbChanges   = desc("tracker_db_changes_total", "Records and changes for the database, by result: saved or dropped.", "result")
	dbFailures  = desc("tracker_db_write_failures_total", "Failed writes to the database.")
	dbPending   = desc("tracker_db_pending_changes", "Records and changes waiting to be saved.")
	dbSize      = desc("tracker_db_size_bytes", "Disk space the database takes.")
	dbBackup    = desc("tracker_db_last_backup_timestamp_seconds", "When the latest backup was made; 0 if none. Absent without a backup directory.")
	natsUp      = desc("tracker_nats_connected", "1 while the NATS connection is up.", "client")
	natsReconn  = desc("tracker_nats_reconnects_total", "Times the NATS connection was re-established.", "client")
	natsRecv    = desc("tracker_nats_messages_received_total", "Messages received from NATS.", "client")
	natsDropped = desc("tracker_nats_messages_dropped_total", "Messages dropped because a subscription fell behind.", "client")
	natsPending = desc("tracker_nats_pending_messages", "Messages received but not yet processed.", "client")
)

func desc(name, help string, labels ...string) *prometheus.Desc {
	return prometheus.NewDesc(name, help, labels, nil)
}

type stateCollector struct{ src Sources }

// NewStateCollector reports the current state of Tracker's components each time it is scraped.
func NewStateCollector(src Sources) prometheus.Collector { return stateCollector{src} }

func (c stateCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{buildInfo, storeEvents, storeCap, storeTotal, storeTraces, storeLine,
		traceCap, traceGone, traceCut, incidents,
		alertsByS, activeAl, monSessions, monPending, monOldest,
		recordCap, recordGone, triggerGone, detKeys, detCap, detGone, natsUp, natsReconn, natsRecv, natsDropped, natsPending,
		expRecords, expFailures, expQueue, dbChanges, dbFailures, dbPending, dbSize, dbBackup} {
		ch <- d
	}
}

func (c stateCollector) Collect(ch chan<- prometheus.Metric) {
	gauge := func(d *prometheus.Desc, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, labels...)
	}
	counter := func(d *prometheus.Desc, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.CounterValue, v, labels...)
	}

	gauge(buildInfo, 1, c.src.Version, revision(), runtime.Version())

	if c.src.Store != nil {
		s := c.src.Store()
		gauge(storeEvents, float64(s.Events))
		gauge(storeCap, float64(s.EventCapacity))
		counter(storeTotal, float64(s.EventsWritten))
		gauge(storeTraces, float64(s.Traces))
		gauge(storeLine, float64(s.LineageTraces))
		gauge(traceCap, float64(s.TraceCapacity))
		counter(traceGone, float64(s.TracesExpired), "age")
		counter(traceGone, float64(s.TracesEvictedForSpace), "capacity")
		counter(traceCut, float64(s.SpansDropped), "span")
		counter(traceCut, float64(s.LineageDropped), "lineage")
		for status, n := range s.Incidents {
			gauge(incidents, float64(n), status)
		}
		firing := 0
		for k, n := range s.Alerts {
			gauge(alertsByS, float64(n), k[0], k[1])
			if k[0] == "firing" {
				firing += n
			}
		}
		gauge(activeAl, float64(firing))
		gauge(recordCap, float64(s.AlertCapacity), "alert")
		gauge(recordCap, float64(s.IncidentCapacity), "incident")
		counter(recordGone, float64(s.AlertsEvictedResolved), "alert", "resolved")
		counter(recordGone, float64(s.AlertsEvictedUnresolved), "alert", "unresolved")
		counter(recordGone, float64(s.IncidentsEvictedResolved), "incident", "resolved")
		counter(recordGone, float64(s.IncidentsEvictedUnresolved), "incident", "unresolved")
		counter(triggerGone, float64(s.TriggersEvicted))
	}
	if c.src.Monitor != nil {
		m := c.src.Monitor()
		gauge(monSessions, float64(m.Sessions))
		gauge(monPending, float64(m.PendingCheckpoints))
		gauge(monOldest, m.OldestPendingWaited.Seconds())
	}
	for _, source := range c.src.Detectors {
		for _, d := range source() {
			gauge(detKeys, float64(d.Keys), d.Detector)
			gauge(detCap, float64(d.Capacity), d.Detector)
			counter(detGone, float64(d.Evicted), d.Detector)
		}
	}
	if c.src.Exports != nil {
		for _, x := range c.src.Exports() {
			counter(expRecords, float64(x.Sent), x.Sink, "sent")
			counter(expRecords, float64(x.Dropped), x.Sink, "dropped")
			counter(expRecords, float64(x.Rejected), x.Sink, "rejected")
			counter(expFailures, float64(x.Failures), x.Sink)
			gauge(expQueue, float64(x.Queued), x.Sink)
		}
	}
	if c.src.Database != nil {
		db := c.src.Database()
		counter(dbChanges, float64(db.Saved), "saved")
		counter(dbChanges, float64(db.Dropped), "dropped")
		counter(dbFailures, float64(db.Failures))
		gauge(dbPending, float64(db.Pending))
		gauge(dbSize, float64(db.SizeBytes))
		if db.Backups {
			at := 0.0
			if !db.LastBackup.IsZero() && db.LastBackup.Unix() > 0 {
				at = float64(db.LastBackup.Unix())
			}
			gauge(dbBackup, at)
		}
	}
	for _, source := range c.src.NATS {
		n := source()
		up := 0.0
		if n.Connected {
			up = 1
		}
		gauge(natsUp, up, n.Client)
		counter(natsReconn, float64(n.Reconnects), n.Client)
		counter(natsRecv, float64(n.Received), n.Client)
		counter(natsDropped, float64(n.Dropped), n.Client)
		gauge(natsPending, float64(n.Pending), n.Client)
	}
}

func revision() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				return s.Value
			}
		}
	}
	return "unknown"
}

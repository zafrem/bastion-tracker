// Package export sends Tracker's records to outside log destinations, such as a SIEM. Each destination has its
// own bounded queue, so a slow or unreachable one never delays event processing or the other destinations.
package export

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zafrem/bastion-tracker/internal/metrics"
)

// The kinds of record that are exported.
const (
	Event    = "event"
	Alert    = "alert"
	Incident = "incident"
	Login    = "login"
)

// Record is one entry for a destination.
type Record struct {
	Type string
	Time time.Time
	Data json.RawMessage
}

// Sink is a log destination. Its methods are called from one goroutine at a time.
type Sink interface {
	Name() string
	// Send delivers the whole batch or returns an error, after which the same batch is sent again unless the error
	// wraps ErrRejected.
	Send(ctx context.Context, batch []Record) error
	Close() error
}

// ticker is a Sink with work to do even when no records arrive.
type ticker interface{ Tick() error }

// ErrRejected marks a batch the destination will never accept. It is dropped rather than sent again.
var ErrRejected = errors.New("rejected by the destination")

// Options bounds the queues and sets the pace. Zero values take the defaults.
type Options struct {
	QueueRecords int           // most records waiting per destination (10000)
	QueueBytes   int           // most record bytes waiting per destination (64 MiB)
	BatchRecords int           // most records sent at once (500)
	BatchBytes   int           // a batch is sent once it reaches this size (1 MiB)
	FlushEvery   time.Duration // longest a record waits for its batch to fill (500ms)
	RetryMin     time.Duration // first pause after a failed send (1s), doubling up to RetryMax (30s)
	RetryMax     time.Duration
}

func (o *Options) defaults() {
	set := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	dur := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	set(&o.QueueRecords, 10000)
	set(&o.QueueBytes, 64<<20)
	set(&o.BatchRecords, 500)
	set(&o.BatchBytes, 1<<20)
	dur(&o.FlushEvery, 500*time.Millisecond)
	dur(&o.RetryMin, time.Second)
	dur(&o.RetryMax, 30*time.Second)
}

type queue struct {
	sink    Sink
	records chan Record
	bytes   atomic.Int64 // waiting or being sent

	queued                            atomic.Int64
	sent, dropped, rejected, failures atomic.Uint64
}

// Exporter queues records and delivers them to every destination.
type Exporter struct {
	opts   Options
	queues []*queue

	ctx    context.Context // ends when Close gives up on delivery
	cancel context.CancelFunc
	stop   chan struct{} // closed when Close begins
	once   sync.Once
	wg     sync.WaitGroup
}

// New starts delivering to the given destinations.
func New(opts Options, sinks ...Sink) *Exporter {
	opts.defaults()
	ctx, cancel := context.WithCancel(context.Background())
	e := &Exporter{opts: opts, ctx: ctx, cancel: cancel, stop: make(chan struct{})}
	for _, s := range sinks {
		q := &queue{sink: s, records: make(chan Record, opts.QueueRecords)}
		e.queues = append(e.queues, q)
		e.wg.Add(1)
		go e.run(q)
	}
	return e
}

// Export queues a record for every destination without waiting. The value is serialized before Export returns,
// so the caller may change it afterwards. A record that does not fit in a destination's queue is dropped for
// that destination and counted.
func (e *Exporter) Export(kind string, at time.Time, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		log.Printf("[export] cannot serialize a %q record: %v", kind, err) // #nosec G706 -- quoted kind, encoder error
		for _, q := range e.queues {
			q.dropped.Add(1)
		}
		return
	}
	r := Record{Type: kind, Time: at, Data: data}
	size := int64(len(data))
	for _, q := range e.queues {
		select {
		case <-e.stop:
			q.dropped.Add(1)
			continue
		default:
		}
		if q.bytes.Add(size) > int64(e.opts.QueueBytes) {
			q.bytes.Add(-size)
			q.dropped.Add(1)
			continue
		}
		q.queued.Add(1)
		select {
		case q.records <- r:
		default:
			q.queued.Add(-1)
			q.bytes.Add(-size)
			q.dropped.Add(1)
		}
	}
}

// Close delivers what is queued, giving up when ctx ends, then closes the destinations.
func (e *Exporter) Close(ctx context.Context) error {
	var err error
	e.once.Do(func() {
		close(e.stop)
		done := make(chan struct{})
		go func() { e.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-ctx.Done():
			e.cancel()
			<-done
		}
		e.cancel()
		for _, q := range e.queues {
			if left := q.queued.Load(); left > 0 {
				q.dropped.Add(uint64(left)) // #nosec G115 -- positive count of records
				q.queued.Store(0)
				err = errors.Join(err, fmt.Errorf("%s: %d records not delivered", q.sink.Name(), left))
			}
			err = errors.Join(err, q.sink.Close())
		}
	})
	return err
}

// Stats reports each destination's progress, for monitoring.
func (e *Exporter) Stats() []metrics.ExportStats {
	out := make([]metrics.ExportStats, 0, len(e.queues))
	for _, q := range e.queues {
		out = append(out, metrics.ExportStats{Sink: q.sink.Name(), Queued: int(q.queued.Load()),
			Sent: q.sent.Load(), Dropped: q.dropped.Load(), Rejected: q.rejected.Load(), Failures: q.failures.Load()})
	}
	return out
}

func (e *Exporter) run(q *queue) {
	defer e.wg.Done()
	idle := time.NewTicker(e.opts.FlushEvery)
	defer idle.Stop()
	for {
		select {
		case r := <-q.records:
			if !e.deliver(q, e.fill(q, r)) {
				return
			}
		case <-idle.C:
			if t, ok := q.sink.(ticker); ok {
				if err := t.Tick(); err != nil {
					log.Printf("[export] %s: %v", q.sink.Name(), err)
				}
			}
		case <-e.stop:
			for {
				select {
				case r := <-q.records:
					if !e.deliver(q, e.fill(q, r)) {
						return
					}
				default:
					return
				}
			}
		}
	}
}

// fill adds waiting records to a batch until it is full, old enough, or the exporter is closing.
func (e *Exporter) fill(q *queue, first Record) []Record {
	batch, size := []Record{first}, len(first.Data)
	timer := time.NewTimer(e.opts.FlushEvery)
	defer timer.Stop()
	add := func(r Record) { batch, size = append(batch, r), size+len(r.Data) }
	for len(batch) < e.opts.BatchRecords && size < e.opts.BatchBytes {
		select {
		case r := <-q.records:
			add(r)
		case <-timer.C:
			return batch
		case <-e.stop:
			// Take what is already there, without waiting for more.
			select {
			case r := <-q.records:
				add(r)
			default:
				return batch
			}
		}
	}
	return batch
}

// deliver sends a batch until it is accepted or rejected. It returns false when Close has given up.
func (e *Exporter) deliver(q *queue, batch []Record) bool {
	pause := e.opts.RetryMin
	failing := false
	for e.ctx.Err() == nil {
		err := q.sink.Send(e.ctx, batch)
		n := uint64(len(batch))
		switch {
		case err == nil:
			q.sent.Add(n)
			if failing {
				log.Printf("[export] %s: delivering again", q.sink.Name())
			}
		case errors.Is(err, ErrRejected):
			q.rejected.Add(n)
			log.Printf("[export] %s: dropped %d records: %q", q.sink.Name(), n, err.Error()) // #nosec G706 -- quoted
		default:
			q.failures.Add(1)
			if !failing { // once per outage; the failure counter shows that it continues
				log.Printf("[export] %s: send failed, retrying: %q", q.sink.Name(), err.Error()) // #nosec G706 -- quoted
				failing = true
			}
			select {
			case <-time.After(pause):
			case <-e.ctx.Done():
			}
			pause = min(2*pause, e.opts.RetryMax)
			continue
		}
		size := 0
		for _, r := range batch {
			size += len(r.Data)
		}
		q.bytes.Add(-int64(size))
		q.queued.Add(-int64(len(batch)))
		return true
	}
	return false
}

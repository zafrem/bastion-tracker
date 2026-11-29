package persist

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zafrem/bastion-tracker/internal/metrics"
	"github.com/zafrem/bastion-tracker/internal/models"
	"github.com/zafrem/bastion-tracker/internal/users"
)

// The record kinds beyond the store's observer kinds.
const (
	KindUser        = "user"         // users.Saved
	KindUserDeleted = "user_deleted" // the user name, a string
)

const batchSize = 5000 // most changes in one transaction

type statement struct {
	query string
	args  []any
}

// change is one thing waiting to be saved.
type change struct {
	key        string // changes with the same key replace one another; empty = never
	state      bool   // a record's present state, which is worth more room than one more event
	statements []statement
	size       int
}

// DB is an open database. Record queues a change; a single writer saves the queue.
type DB struct {
	opts Options
	sql  *sql.DB

	mu    sync.Mutex
	queue []*change
	byKey map[string]int // key → position in queue
	count int            // changes queued or being written
	bytes int

	wake    chan struct{}
	stop    chan struct{}
	done    chan struct{}
	ctx     context.Context // ends when Close gives up
	cancel  context.CancelFunc
	once    sync.Once
	started atomic.Bool

	saved, dropped, failures atomic.Uint64
	failing                  atomic.Bool
	lastBackup               atomic.Int64 // Unix nanoseconds
}

// Open opens or creates the database. Call Load, then Start.
func Open(ctx context.Context, opts Options) (*DB, error) {
	opts.defaults()
	handle, err := open(ctx, opts.Path)
	if err != nil {
		return nil, err
	}
	run, cancel := context.WithCancel(context.Background())
	d := &DB{opts: opts, sql: handle, byKey: map[string]int{}, wake: make(chan struct{}, 1),
		stop: make(chan struct{}), done: make(chan struct{}), ctx: run, cancel: cancel}
	d.lastBackup.Store(d.newestBackup().UnixNano())
	return d, nil
}

// Start begins saving queued changes.
func (d *DB) Start() {
	if d.started.CompareAndSwap(false, true) {
		go d.run()
	}
}

// Record queues a record to be saved. It never waits: when the queue is full, because the database has not been
// writable for a long time, the change is dropped and counted. The record is serialized before Record returns.
func (d *DB) Record(kind string, at time.Time, record any) {
	c, err := changeFor(kind, at, time.Now(), record)
	if err != nil {
		log.Printf("[database] a %q record was not saved: %q", kind, err.Error()) // #nosec G706 -- quoted
		d.dropped.Add(1)
		return
	}
	select {
	case <-d.stop:
		d.dropped.Add(1)
		return
	default:
	}
	d.mu.Lock()
	ok := d.addLocked(c)
	d.mu.Unlock()
	if !ok {
		d.dropped.Add(1)
		return
	}
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// addLocked queues a change. A later change of the same record takes the earlier one's place, so that records
// are first saved in the order they were created.
func (d *DB) addLocked(c *change) bool {
	if i, ok := d.byKey[c.key]; ok && c.key != "" {
		d.bytes += c.size - d.queue[i].size
		d.queue[i] = c
		return true
	}
	room := 1
	if c.state {
		room = 2 // the latest state of a record matters more than one more event
	}
	if d.count >= room*d.opts.MaxPending || d.bytes+c.size > room*d.opts.MaxPendingBytes {
		return false
	}
	if c.key != "" {
		d.byKey[c.key] = len(d.queue)
	}
	d.queue = append(d.queue, c)
	d.count++
	d.bytes += c.size
	return true
}

// take removes up to batchSize changes from the queue. They stay counted until written.
func (d *DB) take() []*change {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := min(len(d.queue), batchSize)
	batch := d.queue[:n:n]
	d.queue = append([]*change(nil), d.queue[n:]...)
	d.indexLocked()
	return batch
}

// putBack returns a batch that could not be written to the front of the queue, leaving out what has since been
// replaced.
func (d *DB) putBack(batch []*change) {
	d.mu.Lock()
	defer d.mu.Unlock()
	front := make([]*change, 0, len(batch)+len(d.queue))
	for _, c := range batch {
		if _, replaced := d.byKey[c.key]; replaced && c.key != "" {
			d.count--
			d.bytes -= c.size
			continue
		}
		front = append(front, c)
	}
	d.queue = append(front, d.queue...)
	d.indexLocked()
}

func (d *DB) indexLocked() {
	clear(d.byKey)
	for i, c := range d.queue {
		if c.key != "" {
			d.byKey[c.key] = i
		}
	}
}

func (d *DB) write(batch []*change) error {
	return inTx(d.ctx, d.sql, func(tx *sql.Tx) error {
		prepared := map[string]*sql.Stmt{}
		defer func() {
			for _, s := range prepared {
				_ = s.Close()
			}
		}()
		for _, c := range batch {
			for _, st := range c.statements {
				p, ok := prepared[st.query]
				if !ok {
					var err error
					if p, err = tx.PrepareContext(d.ctx, st.query); err != nil {
						return err
					}
					prepared[st.query] = p
				}
				if _, err := p.ExecContext(d.ctx, st.args...); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (d *DB) run() {
	defer close(d.done)
	for {
		select {
		case <-d.wake:
			select { // let a batch gather
			case <-time.After(d.opts.FlushEvery):
			case <-d.stop:
			}
		case <-d.stop:
		}
		if !d.drain() {
			return
		}
		select {
		case <-d.stop:
			return
		default:
		}
	}
}

// drain writes until the queue is empty. It returns false when Close has given up.
func (d *DB) drain() bool {
	pause := d.opts.RetryMin
	for d.ctx.Err() == nil {
		batch := d.take()
		if len(batch) == 0 {
			return true
		}
		if err := d.write(batch); err != nil {
			d.putBack(batch)
			d.failures.Add(1)
			if !d.failing.Swap(true) { // once per outage; the failure counter shows that it continues
				log.Printf("[database] cannot write, will keep trying: %q", err.Error()) // #nosec G706 -- quoted
			}
			select {
			case <-d.stop: // closing: no time for long pauses
				pause = d.opts.FlushEvery
				select {
				case <-time.After(pause):
				case <-d.ctx.Done():
				}
			default:
				select {
				case <-time.After(pause):
				case <-d.stop:
				case <-d.ctx.Done():
				}
				pause = min(2*pause, d.opts.RetryMax)
			}
			continue
		}
		pause = d.opts.RetryMin
		if d.failing.Swap(false) {
			log.Print("[database] writing again")
		}
		d.saved.Add(uint64(len(batch)))
		d.mu.Lock()
		for _, c := range batch {
			d.count--
			d.bytes -= c.size
		}
		d.mu.Unlock()
	}
	return false
}

// Close saves what is queued, giving up when ctx ends, and closes the file.
func (d *DB) Close(ctx context.Context) error {
	var err error
	d.once.Do(func() {
		d.Start() // so that anything queued is written even if Start was never called
		close(d.stop)
		select {
		case <-d.done:
		case <-ctx.Done():
			d.cancel()
			<-d.done
		}
		d.cancel()
		d.mu.Lock()
		left := d.count
		d.mu.Unlock()
		if left > 0 {
			d.dropped.Add(uint64(left)) // #nosec G115 -- positive count of changes
			err = fmt.Errorf("database: %d changes were not saved", left)
		}
		err = errors.Join(err, d.sql.Close())
	})
	return err
}

// Healthy reports whether the last write succeeded.
func (d *DB) Healthy() bool { return !d.failing.Load() }

// Stats reports the database's progress, for monitoring.
func (d *DB) Stats() metrics.DatabaseStats {
	d.mu.Lock()
	pending := d.count
	d.mu.Unlock()
	st := metrics.DatabaseStats{Saved: d.saved.Load(), Dropped: d.dropped.Load(), Failures: d.failures.Load(),
		Pending: pending, SizeBytes: d.size(), Backups: d.opts.BackupDir != ""}
	if ns := d.lastBackup.Load(); ns > 0 {
		st.LastBackup = time.Unix(0, ns)
	}
	return st
}

// ─── What is saved for each kind of record ────────────────────────────────────

const (
	insertEvent = "INSERT INTO events (time_ns, event_id, received_ns, payload) VALUES (?, ?, ?, ?) " +
		"ON CONFLICT (time_ns, event_id) DO NOTHING"
	upsertRecord = "INSERT INTO records (kind, id, updated_ns, resolved, deleted, data) VALUES (?, ?, ?, ?, ?, ?) " +
		"ON CONFLICT (kind, id) DO UPDATE SET updated_ns = excluded.updated_ns, resolved = excluded.resolved, " +
		"deleted = excluded.deleted, data = excluded.data"
	raiseNumber = "INSERT INTO meta (key, value) VALUES (?, ?) " +
		"ON CONFLICT (key) DO UPDATE SET value = max(value, excluded.value)"
	insertHistory = "INSERT INTO history (kind, at_ns, data) VALUES (?, ?, ?)"
)

// idNumber is the number at the end of an ID such as ALT-0042 (0 if there is none).
func idNumber(id string) int64 {
	n, err := strconv.ParseInt(id[strings.LastIndexByte(id, '-')+1:], 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func changeFor(kind string, at, now time.Time, record any) (*change, error) {
	if name, ok := record.(string); ok { // a deletion
		of := map[string]string{"token_deleted": "token", KindUserDeleted: KindUser}[kind]
		if of == "" {
			return nil, fmt.Errorf("unknown kind of deletion %q", kind)
		}
		c := &change{key: of + "/" + name, state: true, size: len(name),
			statements: []statement{{upsertRecord, []any{of, name, now.UnixNano(), 0, 1, nil}}}}
		if of == "token" {
			c.statements = append(c.statements, statement{raiseNumber, []any{"seq:token", idNumber(name)}})
		}
		return c, nil
	}
	data, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	c := &change{size: len(data)}
	state := func(kind, id string, resolved, numbered bool) {
		c.key, c.state = kind+"/"+id, true
		c.statements = []statement{{upsertRecord, []any{kind, id, now.UnixNano(), resolved, 0, data}}}
		if numbered {
			c.statements = append(c.statements, statement{raiseNumber, []any{"seq:" + kind, idNumber(id)}})
		}
	}
	switch r := record.(type) {
	case models.BastionEvent:
		c.statements = []statement{{insertEvent, []any{r.Timestamp.UnixNano(), r.EventID, now.UnixNano(), data}}}
	case models.Alert:
		state("alert", r.AlertID, r.Status == models.AlertResolved, true)
	case models.Incident:
		state("incident", r.IncidentID, r.Status == models.IncidentResolved, true)
	case models.HoneyToken:
		state("token", r.TokenID, false, true)
	case users.Saved:
		state(KindUser, r.Name, false, false)
	case *users.Saved:
		state(KindUser, r.Name, false, false)
	case models.HoneyTokenTrigger:
		c.statements = []statement{{insertHistory, []any{"trigger", now.UnixNano(), data}}}
	case models.LoginAuditEvent:
		c.statements = []statement{{insertHistory, []any{"login", at.UnixNano(), data}}}
	default:
		return nil, fmt.Errorf("unknown record type %T", record)
	}
	return c, nil
}

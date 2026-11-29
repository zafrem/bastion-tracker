// Package persist keeps Tracker's records in a SQLite file, so that they survive a restart. Tracker goes on
// reading from memory: every record and change is saved here as it happens, and read back at start.
package persist

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // the "sqlite" driver, written in Go
)

// Options configures the database. Zero values take the defaults.
type Options struct {
	Path            string
	BackupDir       string        // empty = no backups
	Retention       time.Duration // how long events are kept (0 = forever)
	RecordRetention time.Duration // how long resolved alerts and incidents, triggers and logins are kept (0 = forever)

	MaxPending      int           // most changes waiting to be saved (100000)
	MaxPendingBytes int           // most bytes of them (128 MiB)
	FlushEvery      time.Duration // longest a change waits to be saved with others (100ms)
	RetryMin        time.Duration // first pause after a failed write (1s), doubling up to RetryMax (30s)
	RetryMax        time.Duration
}

func (o *Options) defaults() {
	if o.MaxPending <= 0 {
		o.MaxPending = 100_000
	}
	if o.MaxPendingBytes <= 0 {
		o.MaxPendingBytes = 128 << 20
	}
	if o.FlushEvery <= 0 {
		o.FlushEvery = 100 * time.Millisecond
	}
	if o.RetryMin <= 0 {
		o.RetryMin = time.Second
	}
	if o.RetryMax <= 0 {
		o.RetryMax = 30 * time.Second
	}
}

// migrations brings an empty database to the current schema, one version at a time. Add to the end; never change
// one that has been released.
var migrations = []string{`
CREATE TABLE events (
	seq         INTEGER PRIMARY KEY AUTOINCREMENT, -- order of arrival
	time_ns     INTEGER NOT NULL,                  -- the event's own time
	event_id    TEXT    NOT NULL,
	received_ns INTEGER NOT NULL,
	payload     BLOB    NOT NULL,
	UNIQUE (time_ns, event_id)
);
CREATE INDEX events_received ON events (received_ns);

-- Things with a present state: alerts, incidents, honey-tokens and users. deleted marks one removed at run time.
CREATE TABLE records (
	seq        INTEGER PRIMARY KEY, -- order of creation
	kind       TEXT    NOT NULL,
	id         TEXT    NOT NULL,
	updated_ns INTEGER NOT NULL,
	resolved   INTEGER NOT NULL DEFAULT 0,
	deleted    INTEGER NOT NULL DEFAULT 0,
	data       BLOB,
	UNIQUE (kind, id)
);

-- Things that happened once: honey-token triggers and logins.
CREATE TABLE history (
	seq   INTEGER PRIMARY KEY AUTOINCREMENT,
	kind  TEXT    NOT NULL,
	at_ns INTEGER NOT NULL,
	data  BLOB    NOT NULL
);
CREATE INDEX history_kind ON history (kind, seq);
CREATE INDEX history_at ON history (at_ns);

-- The highest ID number given out for each kind, which outlives the records themselves.
CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
`}

// open connects to the file, creating and upgrading it as needed. Only one process can hold it at a time.
func open(ctx context.Context, path string) (*sql.DB, error) {
	if path == "" || strings.ContainsRune(path, '?') {
		return nil, fmt.Errorf("database: %q is not a usable file path", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	// Created here so that it is readable only by its owner; SQLite's side files take the same permissions.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- path from operator config
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(2000)&_pragma=locking_mode(EXCLUSIVE)"+
		"&_pragma=auto_vacuum(INCREMENTAL)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	// One connection: it holds the file's lock for as long as Tracker runs, and SQLite has one writer anyway.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := migrate(ctx, db, path); err != nil {
		closeErr := db.Close()
		if strings.Contains(err.Error(), "database is locked") {
			err = fmt.Errorf("%w (is another Tracker using this file?)", err)
		}
		return nil, errors.Join(fmt.Errorf("database %s: %w", path, err), closeErr)
	}
	return db, nil
}

func migrate(ctx context.Context, db *sql.DB, path string) error {
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > len(migrations) {
		return fmt.Errorf("written by a newer Tracker (schema %d, this one knows %d)", version, len(migrations))
	}
	if version > 0 && version < len(migrations) {
		// Going back to the previous release means restoring this copy.
		copyPath := fmt.Sprintf("%s.before-v%d", path, len(migrations))
		if err := vacuumInto(ctx, db, copyPath); err != nil {
			return fmt.Errorf("copying before the upgrade: %w", err)
		}
	}
	for v := version; v < len(migrations); v++ {
		if err := inTx(ctx, db, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, migrations[v]); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", v+1))
			return err
		}); err != nil {
			return fmt.Errorf("upgrade to schema %d: %w", v+1, err)
		}
	}
	// A write now takes the lock, so that a second Tracker fails at start rather than later.
	_, err := db.ExecContext(ctx, "INSERT INTO meta (key, value) VALUES ('opened_ns', ?) "+
		"ON CONFLICT (key) DO UPDATE SET value = excluded.value", time.Now().UnixNano())
	return err
}

func inTx(ctx context.Context, db *sql.DB, f func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

// vacuumInto writes a consistent copy of the database to a new file, readable only by its owner.
func vacuumInto(ctx context.Context, db *sql.DB, path string) error {
	tmp := path + ".part"
	if err := removeIfThere(tmp); err != nil {
		return err
	}
	// SQLite writes into an empty file if there is one, and so keeps these permissions.
	if err := os.WriteFile(tmp, nil, 0o600); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", tmp); err != nil {
		return errors.Join(err, removeIfThere(tmp))
	}
	return os.Rename(tmp, path)
}

func removeIfThere(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

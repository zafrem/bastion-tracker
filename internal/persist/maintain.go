package persist

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

const (
	backupStamp = "20060102T150405.000000000Z"
	// BackupsKept is how many daily copies are kept.
	BackupsKept = 7
	backupEvery = 24 * time.Hour
	pruneBatch  = 5000
)

var backupName = regexp.MustCompile(`^tracker-(\d{8}T\d{6}\.\d{9}Z)\.db$`)

// Maintain deletes what is older than the retention periods and makes the daily backup, at start and then every
// interval, until ctx ends.
func (d *DB) Maintain(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		now := time.Now()
		if err := d.Prune(ctx, now); err != nil && ctx.Err() == nil {
			log.Printf("[database] removing old records failed: %q", err.Error()) // #nosec G706 -- quoted
		}
		if d.opts.BackupDir != "" && now.Sub(time.Unix(0, d.lastBackup.Load())) >= backupEvery {
			if path, err := d.Backup(ctx); err != nil && ctx.Err() == nil {
				log.Printf("[database] backup failed: %q", err.Error()) // #nosec G706 -- quoted
			} else if err == nil {
				log.Printf("[database] backup written to %q", path) // #nosec G706 -- operator path, quoted
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Prune deletes records older than the retention periods, a batch at a time so that saving is not held up, and
// gives the space back. Unresolved alerts and incidents are never deleted.
func (d *DB) Prune(ctx context.Context, now time.Time) error {
	remove := func(query string, cutoff time.Time) error {
		for {
			res, err := d.sql.ExecContext(ctx, query, cutoff.UnixNano(), pruneBatch)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n < pruneBatch {
				return err
			}
		}
	}
	if d.opts.Retention > 0 {
		if err := remove("DELETE FROM events WHERE seq IN (SELECT seq FROM events WHERE received_ns < ? LIMIT ?)",
			now.Add(-d.opts.Retention)); err != nil {
			return err
		}
	}
	if d.opts.RecordRetention > 0 {
		cutoff := now.Add(-d.opts.RecordRetention)
		for _, q := range []string{
			"DELETE FROM records WHERE seq IN (SELECT seq FROM records WHERE kind IN ('alert', 'incident') AND resolved = 1 AND updated_ns < ? LIMIT ?)",
			"DELETE FROM history WHERE seq IN (SELECT seq FROM history WHERE at_ns < ? LIMIT ?)",
		} {
			if err := remove(q, cutoff); err != nil {
				return err
			}
		}
	}
	// The pragma frees one page for each row read.
	rows, err := d.sql.QueryContext(ctx, "PRAGMA incremental_vacuum")
	if err != nil {
		return err
	}
	for rows.Next() {
	}
	return errors.Join(rows.Err(), rows.Close())
}

// Backup writes a copy of the database into the backup directory, deletes the oldest copies beyond BackupsKept,
// and returns the new file's path. Saving waits while the copy is made.
func (d *DB) Backup(ctx context.Context) (string, error) {
	if d.opts.BackupDir == "" {
		return "", errors.New("no backup directory configured")
	}
	if err := os.MkdirAll(d.opts.BackupDir, 0o700); err != nil {
		return "", err
	}
	now := time.Now()
	path := filepath.Join(d.opts.BackupDir, "tracker-"+now.UTC().Format(backupStamp)+".db")
	if err := vacuumInto(ctx, d.sql, path); err != nil {
		return "", err
	}
	d.lastBackup.Store(now.UnixNano())
	names, err := d.backups()
	if err != nil {
		return path, err
	}
	for len(names) > BackupsKept {
		if err := os.Remove(filepath.Join(d.opts.BackupDir, names[0])); err != nil {
			return path, err
		}
		names = names[1:]
	}
	return path, nil
}

// backups lists the copies this package made, oldest first. Other files are left alone.
func (d *DB) backups() ([]string, error) {
	entries, err := os.ReadDir(d.opts.BackupDir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if backupName.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

// newestBackup is when the latest copy was made, or the zero Unix time if there is none.
func (d *DB) newestBackup() time.Time {
	none := time.Unix(0, 0)
	if d.opts.BackupDir == "" {
		return none
	}
	names, err := d.backups()
	if err != nil || len(names) == 0 {
		return none
	}
	at, err := time.Parse(backupStamp, backupName.FindStringSubmatch(names[len(names)-1])[1])
	if err != nil {
		return none
	}
	return at
}

// size is the space the database takes on disk, with its write-ahead log.
func (d *DB) size() int64 {
	var total int64
	for _, p := range []string{d.opts.Path, d.opts.Path + "-wal"} {
		if info, err := os.Stat(p); err == nil {
			total += info.Size()
		}
	}
	return total
}

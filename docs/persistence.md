# Saving records (SQLite)

By default Tracker keeps everything in memory, and a restart erases it. Give it a file and it saves its records in
a [SQLite](https://sqlite.org) database and reads them back at start. There is no database server to install. This
suits one person or one machine, for example with a local LLM.

## Switching it on

```yaml
storage:
  sqlite_path: ./data/tracker.db   # empty = memory only; or env TRACKER_SQLITE_PATH
  backup_dir: /mnt/backup/tracker  # optional daily copy, ideally on another disk
  retention_days: 30               # age at which events leave the database (also the trace retention)
  record_retention_days: 365       # resolved alerts and incidents, honey-token triggers, logins (0 = forever)
```

With Docker, use the volume that `docker-compose.yml` mounts:

```bash
TRACKER_SQLITE_PATH=/var/lib/tracker/tracker.db docker compose up -d --build
```

Tracker refuses to start if a configured database cannot be used: an unwritable path, a damaged file, a file
written by a newer version, or one another Tracker is using. Removing the setting returns to memory only.

## How it works

Tracker still reads everything from memory. Each record and change is also queued and written to the database,
usually within a fraction of a second. At start the saved records are loaded into memory again, without raising
alerts, sending notifications or exporting them to a SIEM a second time. The detection rules replay the saved events,
so a restart does not reset their counts.

**The database does not enlarge what you can see.** Dashboards, lists and searches cover what memory holds: by
default the latest 10,000 events, 50,000 traces and 10,000 alerts and incidents. At most the latest 500,000 saved
events are read back at start. Older events stay in the file until their retention ends, readable with SQLite tools:

```bash
sqlite3 backup-copy.db "SELECT datetime(received_ns / 1000000000, 'unixepoch'), CAST(payload AS TEXT) FROM events ORDER BY seq DESC LIMIT 20"
```

Query a backup copy: while Tracker runs, it locks the live file.

## What is saved

| Saved | Not saved (empty after a restart) |
|---|---|
| Events with their signatures; traces and lineage are rebuilt from them | Monitor sessions and **pending gate approvals** |
| Alerts and incidents, with their present state | Demo recordings |
| Honey-tokens and their triggers; a deleted default token stays deleted | The list of recent anomalies (their incidents are saved) |
| Login records | Rejected events (`/v1/dead-letter`) |
| Users changed through the API | Metric counters |

Demo events are saved like any other; set `demo.enabled: false` where they are unwanted. Signed exceptions have
their own file (`exceptions.file`).

### Users

A user created, changed or deleted through the API stays that way: **the saved version wins over the
configuration**, including the password. Users never changed that way follow the configuration. Passwords are saved
only as bcrypt hashes. If an administrator's password is lost, stop Tracker and remove the saved version, which
brings the configured one back:

```bash
sqlite3 data/tracker.db "DELETE FROM records WHERE kind = 'user' AND id = 'admin'"
```

## What can still be lost

| Case | Lost |
|---|---|
| Tracker is stopped | Events published over NATS meanwhile |
| Tracker is killed or the machine fails | Changes not yet written, normally well under a second's worth |
| The database cannot be written (disk full, say) | Nothing at first. Processing and alerting continue, changes wait in memory and writing is retried. Beyond 100,000 waiting changes or 128 MiB, new ones are dropped; a restart loses all that were waiting |
| Tracker stops | Changes it cannot write within 10 seconds, and events arriving while it stops |
| Disk failure | Everything since the last backup held on another disk |

While writing fails, `/v1/health` reports `degraded` with `database: down`, and Tracker's log names the error.
An event delivered twice is saved once, but is processed, and can alert, twice, as without a database.

## Protecting the file

The database and its backups hold user names, source addresses and whatever modules put in an event's data, so they
are readable only by their owner. SQLite has no accounts of its own: anyone who can write the file can change or
delete records. The audit signature shows changes to the fields it covers if made without the key; it does **not**
reveal deletions. Keep the file on a local disk, not a network share.

## Backups

With `backup_dir` set, Tracker writes a consistent copy at start if the latest is over a day old, then daily, and
keeps seven (`tracker-<UTC time>.db`). Saving waits while a copy is made. Do not copy the live file yourself.

To restore, stop Tracker and:

```bash
cp /mnt/backup/tracker/tracker-<time>.db data/tracker.db
rm -f data/tracker.db-wal data/tracker.db-shm
```

Changes made after the copy are lost, and alert and incident IDs issued since then are issued again.

## Size and speed

Measured on one development machine, with small events (about 770 bytes each on disk):

| Measure | Result |
|---|---|
| Writing | about 170,000 events per second in a burst of 90,000 |
| Reading back at start | 90,000 events in 0.25 s |
| Backup | 70 MB in 0.1 s |

At one event per second, 30 days take about 2 GB, and seven backups about seven times that. Larger event data takes
proportionally more.

## Upgrades

A newer Tracker upgrades the database at start, after copying it to `<file>.before-v<number>`. To go back to the
previous version, restore that copy. Delete it once you no longer need it.

Metrics: `tracker_db_changes_total{result}`, `tracker_db_write_failures_total`, `tracker_db_pending_changes`,
`tracker_db_size_bytes`, `tracker_db_last_backup_timestamp_seconds`. Alerts `TrackerDatabaseWriteFailing`,
`TrackerDatabaseLosingRecords` and `TrackerDatabaseBackupStale` watch them.

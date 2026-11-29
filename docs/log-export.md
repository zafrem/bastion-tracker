# Log export (SIEM)

Tracker can send its records to outside log systems. Export is **off** until a destination is configured, and both
destinations can run at once.

| Destination | Use it for |
|---|---|
| JSON Lines file | Snowflake, or any agent that follows files: Splunk Universal Forwarder, Filebeat, Fluent Bit, Vector |
| Splunk HTTP Event Collector (HEC) | Sending to Splunk directly |

## Configuration

```yaml
export:
  file:
    path: /var/log/bastion/tracker.jsonl   # empty = off
    max_size_mb: 100                        # rotate at this size
    max_files: 10                           # rotated files kept; older ones are deleted
    rotate_every: 1h                        # also rotate by age (empty = by size only)
  splunk:
    url: https://splunk.example:8088        # empty = off
    token: ""                               # better: env TRACKER_SPLUNK_HEC_TOKEN
    index: ""                               # empty = the token's default index
    ca_file: ""                             # for a collector with a private certificate
  queue_size: 10000                         # records waiting per destination
```

Tracker refuses to start if a configured destination cannot work, for example an unwritable path or a missing token.

## What is sent

| `record_type` | When | `record` holds |
|---|---|---|
| `event` | An event is accepted, including Tracker's own and demo events | The event with its audit signature; `timestamp` is in nanoseconds since 1970 |
| `alert` | An alert fires, escalates, is acknowledged or is resolved | The alert as it now stands |
| `incident` | An incident opens or changes | The incident as it now stands |
| `login` | Someone signs in or fails to | User name, role, source address, outcome |

An alert or incident appears once for each change: take the latest line for an ID to get its state. Rejected events
(`/v1/dead-letter`), user administration and exception changes are not exported.

**Records can contain personal or sensitive data**, such as user names, source addresses and whatever modules put in
an event's `data`. Protect the destination accordingly. Switch the demo off (`demo.enabled: false`) where its
made-up events must not reach your SIEM.

### File format

One JSON object per line:

```json
{"record_type":"alert","time":"2026-11-29T01:02:03.004Z","source":"bastion-tracker","record":{"alert_id":"..."}}
```

The file is readable only by its owner. A full or old file is renamed to `tracker-<UTC time>.jsonl`; names are never
reused. Rotated files beyond `max_files` are deleted **whether or not they were collected**.

## Delivery

- Sending never delays event processing. Each destination has its own queue (`queue_size` records, at most 64 MiB).
- A failed send is retried, with pauses growing to 30 seconds. While the queue is full, **new records are dropped**
  for that destination and counted.
- The queue is in memory: **a restart or crash loses what was not yet sent.** Shutdown waits up to 5 seconds.
- A retried send can deliver a record twice.
- A batch Splunk rejects as bad data is dropped and counted. Other errors, including a wrong token or index, are
  retried so that you can fix them.

Metrics: `tracker_export_records_total{sink,result}`, `tracker_export_failures_total{sink}`,
`tracker_export_queue_records{sink}`. Alerts `TrackerExportFailing` and `TrackerExportLosingRecords` watch them.

## Splunk

1. In Splunk, enable the HTTP Event Collector and create a token. Leave indexer acknowledgement off.
2. Set `export.splunk.url`, and `TRACKER_SPLUNK_HEC_TOKEN` in Tracker's environment.

The URL must use `https`; plain `http` is accepted only for a collector on the same machine. Certificates are always
verified: give a private authority's certificate in `ca_file`. Events arrive with source `bastion-tracker` and
source types `bastion:event`, `bastion:alert`, `bastion:incident` and `bastion:login`:

```
sourcetype="bastion:alert" event.record.severity=critical
```

## Snowflake

Tracker does not connect to Snowflake. Write the file with `rotate_every` set, then load the **rotated** files with
Snowflake's own tools:

```sql
CREATE TABLE IF NOT EXISTS bastion_logs (v VARIANT);
CREATE STAGE IF NOT EXISTS bastion_stage FILE_FORMAT = (TYPE = JSON);

-- from SnowSQL, on the machine that holds the files
PUT file:///var/log/bastion/tracker-*.jsonl @bastion_stage;

COPY INTO bastion_logs FROM @bastion_stage;

SELECT v:time::timestamp_ntz, v:record_type::string, v:record.severity::string, v:record
FROM bastion_logs
WHERE v:record_type = 'alert';
```

The pattern leaves out the file still being written. Schedule the upload often enough that `max_files` does not
delete a file first. For continuous loading, upload to cloud storage and use Snowpipe.

## Tested with

The tests use a stand-in HTTP server for Splunk. Delivery to a real Splunk instance and the Snowflake statements
have **not** been tried; check them in your environment.

## Docker

Give the export directory a volume, and pass the token through the environment (`docker-compose.yml` forwards
`TRACKER_SPLUNK_HEC_TOKEN`).

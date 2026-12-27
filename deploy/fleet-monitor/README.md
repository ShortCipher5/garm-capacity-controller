# Optional fleet monitor

## Select one evaluator

Prefer the writer journal for a newly authorized fleet dashboard. The standalone Node collector below supports older installations and separately commissioned read-only consoles. When a connected writer advertises its own evaluator, the standalone collector declines to evaluate or store a second result. An older CLI journal remains available for offline review. Keep the original files separate. There is no shared incident ID space or journal migration between these two deployments.

### Writer journal

On an approved writer deployment, give the service account a dedicated, empty mode-0700 directory outside the admission ledger, credential paths and enrollment files. The monitor is off unless configured. Add this member to the existing `fleet_dashboard` object. The host name and times below are fictional. Remove the maintenance example when no window is scheduled.

```json
{
  "incidents": {
    "directory": "/var/lib/garm-capacity/incidents",
    "queue_seconds": 300,
    "free_percent": 10,
    "interval_seconds": 60,
    "stage_seconds": 900,
    "temp_growth_mib": 1024,
    "maintenance": [
      {"host": "demo-small", "start": "2030-06-01T01:00:00Z", "end": "2030-06-01T02:00:00Z"}
    ]
  }
}
```

The existing writer supervisor manages the process. No browser or second service is required. Reconfigure only through the approved writer change procedure. The interval defaults to 60 seconds and accepts 15–300. Stage warnings default to 900 seconds and accept 60–43,200. The free percentage applies to runner storage, measured root space and memory. CPU uses the complementary busy percentage. CPU and memory need two distinct current signed samples within two minutes of one another. The root volume and the runner filesystem require separate observations. For writer storage alerts, import a provider `sample` with a stable source, server and verified storage pool, no job ID and the `storage_total_bytes`, `storage_available_bytes`, `storage_total_inodes` and `storage_available_inodes` fields. Keep disk samples distinct from guest usage. A reading expires after three minutes. Three decreasing current readings with stable totals can warn of less than one hour to exhaustion if the observed rate continues. A host without a current signed OS sample has no measured pressure result.

In **Overview → unresolved incidents**, compare the last evaluation, successful snapshot, collection gap and last failure. A successful ledger read can still have missing metric feeds. Two missed intervals make the displayed journal stale. An authority failure makes the journal unavailable. A stopped process cannot report its own outage until restart, so keep process supervision active. Open **Local notification rehearsal** to review unsuppressed conditions. Up to 128 exact-host maintenance windows, each at most 30 days, suppress reminders only during their stated time. No external delivery or automatic recovery is enabled.

Acknowledge with the existing operator certificate and management token. Refresh on a revision conflict. Keep the 160-byte handoff note free of sensitive data. A mute lasts at most 24 hours. Recurrence links to an earlier retained occurrence. Selected signals require explicit newer evidence before recovery.

- The latest 100 audit entries feed a rolling 30-minute distinct failed native-operation count. A missed sequence makes recovery uncertain for that window. Repeated failed allocation observations use a separate 15-minute window. Neither establishes the root cause of an unknown provider response.
- Prepared capacity compares effective and confirmed targets. Stock idle compares linked inventory with a nonzero supported policy target only when inventory is ready and the pool is outside guarded DIR. This cannot confirm registration or availability on GitHub.
- When the optional observation archive is attached, the evaluator reads up to 16 bounded pages over 24 hours. It ignores synthetic and inferred observations. Use the same source, server and original request for related events. Delayed preparation, registration and release warnings describe missing follow-up evidence. A truncated window raises a coverage warning. Two cleanup failures in 30 minutes require verified cleanup or release to resolve. Temporary growth compares the latest two exact-request samples at most five minutes apart with the configured MiB threshold.
- The private, atomically replaced `incidents.json` retains open conditions, the latest 128 occurrences and up to 4,096 recent storage readings. The journal size limit is 32 MiB. If exceeded, the previous file survives and evaluation reports unavailable. Review outstanding events and preserve the file before any authorized rotation. Older writer journals of the same lineage load without a ledger migration. New health fields populate on evaluation. Stop the writer before preserving the journal for an upgrade or rollback. Keep the prior version separately. A restored journal is historical until a fresh authorized pass. Never reuse a journal across lineages.

## Standalone collector

Run only on a separately approved admin host with a loopback HTTPS listener. The monitor uses authenticated GETs, an owner-only incident database and local JSON. It does not open the controller database, start runners or send notifications. It is independent of the browser and optional for commissioning.

## Supervised installation

1. Install Node 22.23 with built-in SQLite on Linux. The [unit](garm-fleet-monitor.service) expects the Node executable at `/usr/bin/node` and a read-only checkout at `/opt/garm-capacity-controller`. Keep the checked-out scripts and web source from the same revision. No npm install is required. Use a dedicated non-login account and group named `garm-monitor`.
2. Copy [config.example.json](config.example.json) to `/etc/garm-fleet-monitor/config.json`. Substitute the canonical local HTTPS origin including the actual port, without a path, trailing slash or credentials. The server certificate must match it. Use a read-only admin credential and matching CA files in the indicated locations, never a management credential. Keep all three regular files owned by the service account, mode 0600, in an administrator-controlled directory. Never commit them.
3. Run the preview as the service account. Verify the fleet monitor rule is false, the expected hosts are present, and that source warnings are understood. Preview performs reads with no incident writes. A failed collection returns warning facts.
4. On the approved deployment only, install the unit under `/etc/systemd/system`, reload systemd, and enable and start `garm-fleet-monitor.service`. The unit creates the private state directory. Inspect service logs and the health command after the first evaluation. Stop the unit before changing site or state paths. Use a different state directory for each installation even when origins match. Retain the prior journal separately.
5. When upgrading an existing manual monitor, omit stateDirectory to keep its adjacent journal or move its consistently closed database to the new location with the same origin suffix and basename `fleet`. Never run two collectors for one site. Protect the state directory, allocate space for permanent incident and outcome history and keep external process supervision separate.

Use these commands from the checkout as the monitor account. The report, rehearsal, health and acknowledgement commands operate on the local journal.

```sh
CONFIG=/etc/garm-fleet-monitor/config.json
node scripts/fleet-monitor.mjs preview "$CONFIG"
node scripts/fleet-monitor.mjs health "$CONFIG"
node scripts/fleet-monitor.mjs rehearse "$CONFIG"
node scripts/fleet-monitor.mjs report "$CONFIG"
```

Health exits 2 for absent, future or stale overview or evaluation evidence. It cannot independently establish supervisor uptime. A three-minute gap between evaluations is recorded on resumption. The optional state directory receives an atomically replaced `report.json` after each evaluation. Treat reports as sensitive historical snapshots. In **Continuity → Local incident journal**, load a fresh private copy. Check successful observation and evaluation times, review open and recovered incidents, and inspect the native outcomes. Rehearsal lists eligible local transitions only.

## Acknowledge and verify

Select an unresolved incident and optional mute minutes. Export the acknowledgement request. Review its site fingerprint, scope, rule, original opening time and requested duration. Use an approved private transfer to the monitor account, mode 0600. Within 15 minutes of the report, apply the reviewed request using a non-sensitive operator alias.

```sh
node scripts/fleet-monitor.mjs respond "$CONFIG" "$REQUEST_FILE" "$OPERATOR_ALIAS"
node scripts/fleet-monitor.mjs report "$CONFIG"
```

The CLI rechecks the incident and rejects a different site fingerprint, closed incident, changed acknowledgement or stale report. The request is unsigned and grants no authority. Local filesystem access is the authority. Existing direct `ack` remains available. Reopen the latest report to verify. Acknowledgement never clears an incident. A recovery requires observed evidence. Temporary muting only affects local preview flags.

## What counts as a failure

The overview carries at most 100 recent audit rows. The monitor deduplicates exact terminal native create/start outcomes by claim digest in SQLite. Two distinct failed operations within 30 minutes trigger the default rule. Configure failedOperations and failureMinutes separately from failedSlots, which counts concurrent failed reservations. Missing sequences raise an audit coverage warning and suppress rolling recovery for the window. This is a count of recorded operations, not a count of failed workflows. Unknown replies, rejected grants and missing records cannot establish failure. Paths without native operation receipts, including guarded operations with no terminal failure event, have incomplete coverage. No controller state is inferred from a monitor incident.

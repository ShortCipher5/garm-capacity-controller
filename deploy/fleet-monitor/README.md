# Optional fleet monitor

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

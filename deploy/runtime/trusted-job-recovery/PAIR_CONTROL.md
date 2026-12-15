# Private pair control interface

[Operator procedure](../../guarded-dir/INSTALLED_PAIR.md) · [client](installed_pair.py)

There is no authorized control endpoint in this checkout. This is the required interface for a separately approved private broker, **not** an instruction to publish the writer. The client has no network listener, host selector, arbitrary command facility, direct writer or database mutation. No App private key or long-lived installation credential belongs on the coordinator. Until an operator binds this interface the trial remains BLOCKED.

## Reviewed inputs

Use root-managed files outside the workspace. The digest of the exact bytes of `/etc/garm-qualification/pair.json` is independently pinned by the protected environment. Its JSON fields are

- `revision` (installed Git commit), `build` (immutable build SHA-256), `binaries` (the six named SHA-256 values in run_acceptance.REQUIRED_BINARIES), `checker` (SHA-256 of /run/garm-qualification/checkrelease), `witness_key` (independent raw Ed25519 public key, lowercase hex), `controller`, `group`, numeric `app_id`, `lane` equal to `controlled_test_lane`.
- `targets.a` and `targets.b` each bind `host`, `identity` (host identity SHA-256), `boot` (boot UUID), `owner_public_key`, `custodian_public_key`, exact GARM `pool`, disposable `repo`, numeric `repo_id` and `workflow_id`, `ref` equal to `garm-qual-reviewed` and commit `sha`. No real profiles belong in source control.

## Transactions

Root-owned, access-restricted Unix socket `/run/garm-qualification/control.sock`. Verify peer credentials both ways and restrict the broker to the protected independent coordinator. Each connection carries one newline-delimited JSON request and one response (2 MiB maximum). No client-selected paths or targets. Request fields are `op`, `case` (first 32 hex digits of SHA-256 of installed-pair/v1/REPOSITORY_ID/RUN_ID), `profile` (approved digest) and fresh `nonce`.

Reply with `data`, `signature` and optional `tokens` keyed by slot. Sign the domain `guarded-dir-pair-control/v1` followed by one NUL and the exact bytes of installed_pair.encode(data) with the independent observer key. Retain the signed transcript privately without bearer values. Data binds the full `request`, UTC `at` (Z, up to microseconds, maximum age 20 seconds), `status` equal to `ok` for success, and `token_hashes` keyed by slot for any tokens. Return signed `inventory: blocked` on failed inventory reconciliation. Do not issue write credentials or open holds on a failed check.

For every readiness response the observer must independently measure `installed` matching the reviewed profile, supply each boolean in CHECKS from its named authority, `old_trial=false`, `limits` (shared 1, warm and idle 0), `counts` (executing jobs, physical instances, charges, registrations and reservations, keys in EMPTY), and `lease_until` equal to the **earliest** stock, host, Actions or control expiry. Include `inventory=complete` and `hosts.a/b` with host, identity, boot, at, reconciled and inventory_sha256. These signed attestations require new bounded post-barrier dirinventory challenge responses over enrolled mTLS, verified boot and writer reconciliation, both at most 30 seconds old. Archive the exact responses against their hashes. Never sign configured expectations as observations.

| Operation | Required private behavior |
| --- | --- |
| inspect | Read only. Verify empty scope and no other trial, 35 minutes of lease. Supply separate App observation grants for both repositories with Actions and contents read only. |
| arm_a | Atomically recheck emptiness, signed deliveries, independent coordinator, exclusive labels and scope. Persist prior test holds, exclusive trial lock, expiry watchdog and single-use dispatch intent **before** admitting test work. Require 30 minutes of lease. |
| arm_b | Recheck all gates while A is still the only charged, assigned original. Require 20 minutes of lease. Persist a single B intent. Never reissue either intent on reconnect. |
| contention | Require A still active, one of each count, at least 15 minutes of lease and B still queued. Include `unassigned` with B run_id, job_id and null or zero runner_id as observed. |
| terminal | Return settled false while retiring. On positive settlement require empty counts and two minutes of lease. Supply the signed archive below. |
| close | Idempotently stop dispatch for this case only, restore its prior holds and revoke all its grants. Sign dispatch_stopped, holds_restored, tokens_revoked and uncertain_charges_retained plus current counts and ownership. Only positive absence warrants `clear`. Never release resources, overwrite another trial or delete a registration. A durable watchdog must do the same on cancellation, expiry or runner loss. |

Arm responses issue only the corresponding repository's Actions-write dispatch token. Each token has a signed `grants.<slot>` with app_id, repositories (one numeric ID), permission (observe or dispatch), expires (effective revocation deadline). Enforce dispatch lifetime at most five minutes through issuer revocation, even if the native token lives longer. Observation grants must cover the 25-minute trial. The broker must refuse replays and serialize with non-Actions operator activity. Restore controls on partial acquisition too.

Both arm_b and contention bind A's `placement` (host, boot, pool, repo_id, workflow_id), `assigned` (run_id, job_id, runner_id), allocation and original digests, new_registration=true, charged_slot=a and ordered creates=[a]. Do not infer exclusivity from polling alone.

## Terminal archive

Publish an immutable standalone consistent v33 SQLite backup and canonical two-job witness as `/run/garm-qualification/CASE/{snapshot.db,witness.json}` using the [installed evidence procedure](../../guarded-dir/OPERATOR_RUNBOOK.md). Keep the existing guarded-dir-turnover/v1 witness signature format. Supply witness_sha256 and signature in the terminal response. The client independently runs checkrelease --pair against these bytes. Earlier released epochs are permitted. Intervening, overlapping or subsequent reservations invalidate this trial.

Sign continuous_custody, peaks (same keys as counts), ordered creates and registrations (both exactly a then b), and events.a/b with assigned, allocation, original and UTC created, registered, retired. Use complete original host journals, stock registration history and writer audit sequences through retirement. Reject gaps or indistinguishable ordering. Preserve the original records on the private path. Only numeric job IDs, timestamps, digests, sequences and fixed diagnostics go into the short-lived Actions receipt.

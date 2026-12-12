# Guarded Incus `dir` Disposable Installed Acceptance

Entry point for CJ to qualify guarded shared autoscaling on **two distinct disposable logical hosts** (`host_a`, `host_b`) and **two private test repositories** (`repo_a`, `repo_b`) with **shared cap 1** and **warm idle 0**.

The manifest requires intake broker, host onboarding, and independent storage exclusion authority configuration for both hosts; omitting any of them on either host fails the manifest load. Readiness requires an explicitly ready exclusive egress path from each exact owner, an eligible onboarding result bound to that exact host, and an exclusion authority reporting `ready_for_exclusion_authority`. An observation-only exclusion authority never qualifies a host for the controlled live lane, and a readiness record alone never counts as installed turnover. The inherited-namespace Incus bridge reports `independent_egress_attachment_unavailable` even with an external signer. The supported qualification path uses the paused private capsule and its independently retained guardian. Each exact owner must report a ready attachment, and the outcome verifier must see uninterrupted custody through closure. The outcome verifier checks the reported v2 interval and exact ordering, the exact signed retirement receipt results (positive original loop removal, single-link removal and final close, and no surviving handle reference), and that each commissioned exclusion authority binding matches the turnover allocation for that host. CJ verifies the original signed receipts and commissions the actual network boundary separately. [Installed continuity gate](../../deploy/guarded-dir/INSTALL_HANDOFF.md#independent-egress-continuity-gate)

For the unattended A/B/A and concurrent mixed-size cases, use the
consolidated operator procedure. It covers candidate and binary pins,
independent roles, zero-prestaging observations, per-job URLs, offline
verification of original signed retirement receipts, and an isolated
upgrade/rollback rehearsal. The two-job verifier below retains its original
manifest contract. [Fleet console and disposable upgrade](../../deploy/guarded-dir/OPERATOR_RUNBOOK.md#fleet-console-and-disposable-upgrade)

## Evidence Separation

| Evidence Class | Source | What It Proves |
| --- | --- | --- |
| `mock_unit_test` | `qualification/guardeddir/test_acceptance.py` | Readiness runner & outcome verifier validation only (**never counts as installed acceptance**) |
| `local_go_race_test` | `go test -race` (`internal/dircustody`, `internal/dirfence`, `internal/dirintake`, `internal/demandobserver`, `internal/tier1writer`, `cmd/capacity-*`) | In-process/loopback mTLS protocol, intake-broker concurrent-assignment sealing, rollback resistance, platform parsers, and atomic release invariants |
| `disposable_installed_readiness` | `run_acceptance.py --mode preflight` on Debian 13 / Linux 6.12 / Incus 7.0.2 / GARM v0.2.2 | Read-only live host readiness (`result: "ready" | "held"`, **always `executed: false`, `passed: false`**) across ext4/loop mounts, AppArmor + BPF cgroup confinement, independent fence, custodian, intake broker, and writer status |
| `disposable_installed_observed` -> `disposable_installed_outcome_verification` | `run_acceptance.py --mode verify-outcome --evidence <observed.json>` | Strict verification of real observed two-repo cap-1 turnover and `lost_ack` + `restart_restore` failure-injection runtime evidence |

## Prerequisites (CJ Owned)

1. Provision two disposable Debian 13 / Linux 6.12 hosts with stock Incus 7.0.2 and local ext4 filesystems, plus stock GARM v0.2.2.
2. Register the two private test repositories in stock GARM v0.2.2 using the guided native handoff. In the commissioning console verify each registration, stage its disabled pools, and preserve each original returned pool ID and first-birth receipt. Follow the runbook for the separate native pool-enable step.
3. Commission the host platform boundary (`deploy/guarded-dir/`): AppArmor profile in `enforce` mode, pinned `BPF_PROG_TYPE_CGROUP_DEVICE` filter via `nativedevice.InstallDirDaemonFilter`, independent `capacity-dir-fence` (separate device/restore domain), independent `capacity-retirement-custodian`, and `capacity-dir-custodian`.
4. **Protected runner transport & controlled test lane (`capacity-dir-intake-broker`)**: Commission the host-side mediating intake broker (`cmd/capacity-dir-intake-broker/README.md`), the per-runner Name-Constrained CA (`provision-ca`), guest `protectedboot.ControlPlaneMediation`, and the host `nftables` no-direct-path table (`deploy/guarded-dir/nftables/garm-dir-mediated-egress.nft.template`) under `workflow_lane: "controlled_test_lane"` with pinned numeric test `allowed_workflow_ids`. See `deploy/guarded-dir/INSTALL_HANDOFF.md` for the complete exact-head runbook. Arbitrary shared-CI workflows remain hard-held until listener/worker credential isolation exists.

## Step 1 — Read-Only Readiness (`--mode preflight`)

```sh
python3 qualification/guardeddir/run_acceptance.py \
  --manifest /etc/garm-dir/acceptance-manifest.json \
  --mode preflight \
  --output /var/lib/garm-dir-acceptance/readiness.json
```

With the inherited-namespace bridge, expect `result == "held"` with `independent_egress_attachment_unavailable`. For the paused private capsule, verify the independently owned guardian attachment on both hosts. The observed-outcome verifier requires both exact owner egress preflights in the embedded readiness record. The readiness record always has `executed == false` and `passed == false`.

## Step 2 — Initialize Observed-Outcome Template (`--mode init-outcome-template`)

```sh
python3 qualification/guardeddir/run_acceptance.py \
  --manifest /etc/garm-dir/acceptance-manifest.json \
  --mode init-outcome-template \
  --readiness /var/lib/garm-dir-acceptance/readiness.json \
  --output /var/lib/garm-dir-acceptance/observed-template.json
```

Use a fresh output path for every command. The runner creates owner-only files, refuses overwrites and rejects duplicate JSON keys. On a timeout, inspect the held probe and collect a fresh preflight. The optional `--readiness` imports only a ready record for the same topology. Final verification still checks freshness and evidence.

Fill every remaining field in the generated JSON from real verified runtime outputs (embed `readiness.json`, record environment digests/versions, baseline status, A active -> B waiting -> A job completion -> A settled intake fence -> A original process & storage retirement -> single atomic release -> B started afterward, plus `lost_ack` and `restart_restore` observed failure injections), and set `"template_status": "observed_complete"`.

## Step 3 — Strictly Verify Observed Installed Outcome (`--mode verify-outcome`)

```sh
python3 qualification/guardeddir/run_acceptance.py \
  --manifest /etc/garm-dir/acceptance-manifest.json \
  --mode verify-outcome \
  --evidence /var/lib/garm-dir-acceptance/observed.json \
  --output /var/lib/garm-dir-acceptance/verification.json
```

`verify-outcome` rejects mock/local-test evidence classes, unfilled templates, stale readiness or fence proofs, unsupported host/Incus/GARM versions, missing `lost_ack` or `restart_restore` evidence, out-of-order timestamps (e.g. B starting before A releases, job assigned before START, retirement before intake closure), mismatched IDs/checkpoints, double releases, or any unauthorized physical write. It also rejects missing, skipped, failed, ineligible, stale, or wrong-host host-onboarding evidence and missing, failed, or observation-only independent storage-exclusion evidence for either host, including an exclusion authority binding that does not match that host's turnover allocation.

## Source-side kernel readback

On a dedicated disposable Linux 6.12 guest with cgroup v2 and a clean loop-device inventory, run the source-side inventory regression as root. It reads the actual process namespaces, executable identities, file descriptors, mounts and block devices. It also checks rejection of a different service digest and an unexpected backing file. Save the full test output and the exact source revision.

```sh
GARM_TEST_PHYSICAL_INVENTORY_KERNEL=1 go test -race -count=1 -v ./internal/dirphysicalinventory -run '^TestLinuxInventoryKernelReadback$'
```

Record this result with repository validation. Installed acceptance additionally requires the two actual commissioned hosts, independently retained custody evidence and completed stock workflow jobs described in the [operator runbook](../../deploy/guarded-dir/OPERATOR_RUNBOOK.md#fleet-console-and-disposable-upgrade).

## Operator Rollback

Use `deploy/guarded-dir/rollback-dir-scaling.sh` to pause new placements first without erasing charges or journals.

The [read-only paired job collector](../../deploy/runtime/trusted-job-recovery/README.md#collect-exact-paired-job-observations)
can capture the original queued B and final A and B attempts for separately
authorized disposable work. Keep the original assignment and completion
observations, commissioned identities and physical receipts for independent
review. A job start timestamp alone cannot establish the assignment instant.

## Independently witnessed three-job turnover

For the dedicated cap-one A/B/A run, retain a private standalone v33 online
backup after the third release. Protect it from concurrent modification.
The independent reviewer must obtain the exact build revision from release
records, the expected original bindings from the commissioning and custody
records, and the completed jobs and assigned runners from the authorized
source. Establish the reviewer's Ed25519 public key out of band, separately
from both hosts' owner and storage keys. Never take that key from a submitted
bundle. Use the [single release binding](../../deploy/guarded-dir/OPERATOR_RUNBOOK.md)
for each original.

The signed JSON contains `revision` (40 lowercase hex digits),
`snapshot_sha256` (lowercase digest of the entire standalone database) and
`jobs` in completion order. Each job has `binding` (the independent binding
object), `source` (the CI Health source identifier), and positive integers
`repository_id`, `workflow_id`, `run_id`, `attempt`, `job_id` and `runner_id`.
Use compact UTF-8 JSON with sorted object keys at every level, Go
`encoding/json` string escaping and no final newline. Sign the ASCII string
`guarded-dir-turnover/v1` followed by one NUL byte and those exact JSON
bytes. Keep the private signing key outside the controller and review tool.

```sh
go run ./qualification/guardeddir/checkrelease --turnover \
  "$REVIEW_LEDGER" "$WITNESS_FILE" "$REVIEWED_REVISION" \
  "$PINNED_REVIEWER_PUBLIC_HEX" "$DETACHED_SIGNATURE_HEX"
```

The verifier checks exactly three reservations, successive epochs 1/1/2,
the shared group and generation, distinct job and runner assignments,
successful completions, both retirement signatures and one release audit
before the next reservation. It reports the receipt digests and sequence
numbers only after the entire review passes. This establishes agreement
between historical records. Installed acceptance still requires independent
checks of the running build, host effects, intake closure, wait behavior,
failure injections and approvals. The tool cannot authorize admission or
release resources.

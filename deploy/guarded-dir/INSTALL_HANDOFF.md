# Guarded Incus `dir` Controlled-Test-Lane Install, Preflight & Rollback Handoff (CJ)

Target scope: **Controlled two-repo, one-slot disposable turnover qualification (`controlled_test_lane`)** on two distinct disposable logical hosts (`host_a`, `host_b`) and two private test repositories (`repo_a`, `repo_b`), shared runner cap `1`, warm idle `0`.

> **Default-off invariant:** Every template, binary, and systemd unit ships strictly default-off (`enable_custody: false`, `enable_fence: false`, `enable_dir_owner: false`, `enable_intake_broker: false`, static systemd units with `Restart=no`). Do **not** activate live scaling on production pools or arbitrary shared-CI workflows.
>
> **Lane separation:** This candidate supports qualification of the **controlled test lane** (explicitly pinned numeric test `allowed_workflow_ids`) ONLY. Arbitrary shared-CI workflows (`shared_ci_arbitrary_workflows`) remain hard-held by code because stock `actions/runner` runs `Runner.Listener` and workflow steps under the same UID (`1001`) with access to `.credentials_rsaparams`. An egress allowlist is **not** credential isolation.
>
> **Evidence boundary:** Preflight (`disposable_installed_readiness`), local Go race tests (`local_go_race_test`), and mock Python unit tests (`mock_unit_test`) **never** count as disposable installed turnover.

---

## Independent egress continuity gate

**Installed START and new releases stay held until CJ commissions an independent enforcement boundary.** The current Incus guest veth and host nftables table do not supply lifetime evidence. A table dump is a current view, and netlink notifications can be lost. Neither rule handles nor later healthy snapshots exclude gaps, alternate interfaces, or a replaced attachment. The existing nftables rules and read-only snapshot remain useful diagnostics. [Linux 6.12 nftables operations](https://www.kernel.org/doc/html/v6.12/networking/netlink_spec/nftables.html) · [Netlink delivery limits](https://man7.org/linux/man-pages/man7/netlink.7.html)

The reviewable alternative is an independently owned, per-allocation private transport with a single packet path to the pinned broker listener and no routed uplink. Commissioning must establish exclusive control of that path and all relevant namespace/interface attachments before START. The guest, private Incus daemon, broker, owner and writer must be unable to add, move, export or rebind a path around it. Include any inherited sockets or FDs and IPv4, IPv6 and L2 paths in the review. Loss of the authority must leave the path closed or continuously confined, with any unproven interval permanently ineligible for attestation. A recovered authority may read already settled, retained evidence for the original. The repo supplies the verifier and transport. The approved installed primitive, owner of namespace/network administration, and independently retained lease history remain CJ's commissioning decision. [Linux network namespace scope](https://man7.org/linux/man-pages/man7/network_namespaces.7.html) · [Linux capability boundaries](https://man7.org/linux/man-pages/man7/capabilities.7.html)

The authority accepts only the read operation `POST /v1/egress/read-continuity` over pinned TLS 1.3 mTLS. The broker and writer have distinct read-only client certificates. The authority resolves an already enrolled lease and authenticates the stock numeric runner binding independently of the request. Its signing key stays in the independent authority's trust domain, outside the broker host's credential mounts and readable process/file space. In particular, the root-UID broker used for local guest corroboration must have no access to the authority's OS or private key. The owner and writer verify a separately pinned Ed25519 public key. No stock API or observer in this repo issues this evidence.

The v2 envelope signs the canonical `ContinuityStatement` JSON under `garm-dir-egress-continuity-sign/v2` followed by a NUL byte. The response is canonical compact JSON, with the exact request echoed, including a fresh challenge, allocation digest, numeric runner ID and name, boot, owner incarnation and scope, native policy digest, commissioned enforcement manifest digest, and single-use lease ID. The authority retains a monotonic boot-bound start and coverage record for that exact boundary before translating it to UTC. A lease cannot be recreated or rebound; an unknown interval or clock mapping holds. The enforcement manifest must name the private path, interface/namespace identities, exact broker endpoint, and controlled policy. A signature only authenticates evidence from the commissioned mechanism.

Normal stock CREATE records an independent opening proof with the broker commission before bootstrap and START. At the actual START claim the writer reads the same lease directly through a fresh challenge. Settlement retains independently signed opening and closing evidence with the same lease origin, covering through closed intake. The settlement checkpoint includes the evidence digest. Before STOP, DELETE, and a new release the writer checks the exact retained opening and closing evidence against its pinned key and immutable commission. A broker-only fence or an old snapshot digest holds. Recovery can read the same previously anchored, complete proof after authority loss and can finish the original pending commit. It cannot open a new lease or finalize an incomplete interval. Process termination and independently verified storage retirement still follow their separate gates.

## 1. Pinned Platform, Versions & Binaries

Verify on **both** disposable logical hosts (`host_a`, `host_b`):

| Component | Required Value | Verification Command |
| --- | --- | --- |
| OS | Debian 13 | `cat /etc/os-release` (`ID=debian`, `VERSION_ID="13"`) |
| Kernel | Linux `6.12.*` | `uname -r` |
| Cgroups | `cgroup2fs` | `stat -fc %T /sys/fs/cgroup` |
| Outer & inner FS | local `ext4` | `findmnt --target "$BACKING_DIR" -o TARGET,SOURCE,FSTYPE,PROPAGATION` and `--target "$PRIVATE_MOUNT"` |
| Incus client & daemon | stock `7.0.2` | `incus version` |
| GARM | stock `v0.2.2` | `garm-cli --version` / server version |
| Stock `actions/runner` release | `2.338.2` (`v2.338.2`, 2026-10-26) | `actions-runner-linux-x64-2.338.2.tar.gz` SHA-256 `baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40` (`arm64`: `670adb2f268fe21dcbb58b3db0e0aa9d5b3bddfe2c651481336e561ff86de945`) |
| Stock `actions/runner` protocol profile | `github-actions-jit-v2-v1/2.338.2` | Exact SHA-256 inventory in `protectedboot.ImageDescriptor` + `capacity-dir-intake-broker preflight` registration/runtime eligibility |

Build from the exact candidate git commit SHA (with `CGO_ENABLED=1` on Debian 13/amd64) and record `sha256sum` of every installed binary:

```sh
git rev-parse HEAD
CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/capacity-native-domain ./cmd/capacity-native-domain
CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/capacity-dir-custodian ./cmd/capacity-dir-custodian
CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/capacity-dir-fence ./cmd/capacity-dir-fence
CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/capacity-dir-intake-broker ./cmd/capacity-dir-intake-broker
CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/capacity-tier1-writer ./cmd/capacity-tier1-writer
CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/capacity-protected-boot ./cmd/capacity-protected-boot
CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/capacity-ledger ./cmd/capacity-ledger
sha256sum /usr/local/sbin/capacity-{native-domain,dir-custodian,dir-fence,dir-intake-broker,tier1-writer,protected-boot,ledger}
```

---

## 2. Artifacts, Guest Image & Trust Inputs

### 2.1 Guest Image Requirements (Pinned Stock `actions/runner`)
Inside the disposable container image (never modifying system `/etc/ssl/certs`):
1. `/usr/lib/garm-capacity/protected-init` (`0755`, root:root) — compiled `capacity-protected-boot`, SHA-256 pinned in `ImageDescriptor.InitSHA256 == LauncherSHA256`.
2. `/opt/actions-runner/{bin,externals}` — stock `actions/runner` `2.338.2` (verified archive SHA-256 `baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40` for `linux-x64` or `670adb2f268fe21dcbb58b3db0e0aa9d5b3bddfe2c651481336e561ff86de945` for `linux-arm64`), root-owned, non-writable, no symlinks/setuid, exact SHA-256 map in `ImageDescriptor.Files` & `BundleDigest`.
3. `/var/lib/garm-capacity/.protected-runner-layout` and `/run/garm-capacity/.protected-runner-layout` — root-owned `0600` layout markers.
4. `/etc/garm-capacity/broker-control-plane-ca.pem` (`0444`, root:root) and `/etc/garm-capacity/launch.json` (`0600`, root:root) are **NOT placed manually**; they are commissioned automatically during normal stock `CREATE` (`capacity-tier1-writer` -> `POST /v1/intake/commission` on `capacity-dir-intake-broker`), persisted durably in SQLite (`guarded_dir_broker_commissions`) BEFORE `START`, and delivered + cryptographically verified inside the stopped guest by `nativeapi.DeliverBootstrap` (`broker-control-plane-ca.pem` `0444` verified for exact SHA-256 and critical Name Constraints, followed by `launch.json` carrying bound `mediation` and `jit`).
5. Bound guest mediation fields written into `/etc/garm-capacity/launch.json` by stock `CREATE` commissioning:
   - `"protocol_profile": "github-actions-jit-v2-v1/2.338.2"`
   - `"runner_arch": "x64"` (or `"arm64"`)
   - `"runner_archive_sha256": "baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40"` (matching `runner_arch`)
   - `"workflow_lane": "controlled_test_lane"`
   - `"allowed_workflow_ids": [<numeric_workflow_id>]` (sorted positive integers)
   - `"proxy_url": "http://<host_transit_ip>:<broker_port>"`
   - `"ca_path": "/etc/garm-capacity/broker-control-plane-ca.pem"`
   - `"ca_sha256": "<64-hex>"`
   - `"ca_pem": "<public per-runner Name-Constrained CA PEM>"`
   - `"control_plane_hosts": ["broker.actions.githubusercontent.com", ...]`
   - `"no_proxy": "localhost,127.0.0.1"`
   `protectedinit.Boot()` verifies the delivered CA's critical X.509 Name Constraints and digest, then launches `Runner.Listener` with `HTTPS_PROXY`, `https_proxy`, `NO_PROXY`, `SSL_CERT_FILE=/etc/garm-capacity/broker-control-plane-ca.pem`, and `SSL_CERT_DIR=/nonexistent` (zero system TLS store modification). Missing broker commissioning holds `START` with zero unmanaged fallback.

### 2.2 Host Policies & Config Templates
Install templates from `deploy/guarded-dir/` on **each** disposable host (distinct values per host, distinct private keys/SPKIs per role, zero credential sharing):
- AppArmor profile: `deploy/guarded-dir/apparmor/garm-dir-private-daemon.profile.template` (enforce mode)
- BPF cgroup device filter: installed on the private daemon cgroup via `nativedevice.InstallDirDaemonFilter`
- Supplemental no-direct-path nftables rules and point-in-time diagnostic: `deploy/guarded-dir/nftables/garm-dir-mediated-egress.nft.template` loaded via `nft -f` (permits ONLY `guest_ip -> host_transit_ip:broker_port` TCP in `host_input` + established/related return in `host_output`; drops ALL forwarded traffic in `transit`)
- Service configs (mode `0600`, root-owned):
  - `deploy/guarded-dir/config/dir-custodian.json.template`
  - `deploy/guarded-dir/config/dir-fence.json.template` (anchor on separate `st_dev` / restore domain)
  - `deploy/guarded-dir/config/dir-intake-broker.json.template` (anchor outside writer restore domain; `workflow_lane: "controlled_test_lane"`, exact numeric `allowed_workflow_ids`, pinned `mediation_ca_sha256`, exact `no_direct_path_egress`)
  - `deploy/guarded-dir/config/dir-owner.json.template`
  - `deploy/guarded-dir/config/tier1-writer-dir.json.template`
- Static systemd units: `deploy/guarded-dir/systemd/*.service.template`

### 2.3 Trust Inputs Checklist (Per Role, Never Shared)
- Distinct Ed25519 signing seeds (64 lowercase hex, `0600`) for writer CREATE, owner receipts, the storage custodian and intake broker fences. The egress authority keeps its own private signer. Do not copy it to the broker, host mount, writer or owner. Remove the legacy continuity seed and gap fields from broker configuration. Preserve old journals and charges.
- Match `continuity_authority.pin` on the broker and writer and `intake_authority.continuity` on the owner. Each pin contains the same independently furnished `public_key_hex`, `lease_id`, and `enforcement_sha256` for this allocation. The writer's endpoint configuration is nested under `intake_authority`. The owner requires the intake authority configuration plus the public pin and does not need egress reader credentials.
- Distinct TLS 1.3 mTLS certs & pinned SPKI SHA-256s: owner client vs writer reader vs promoter vs custodian reader vs intake-broker owner/reader/commissioner (`commissioner_spki_sha256` / `commission_tls`).
- Per-runner Name-Constrained mediation CA (`provision-ca`): cert `0444`, private key `0600` (never in `/etc/ssl/certs`, never logged); delivered automatically into the stopped guest by `DeliverBootstrap` during normal stock `CREATE`.
- Read-only GitHub token in `github-reader.json` (`0600`) scoped strictly to the two private test repositories + explicit numeric GitHub repository IDs and controlled test workflow IDs.
- Manual repository & pool registration through stock GARM v0.2.2 (keep repo registration and removal manual).

---

## 3. Provisioning & Read-Only Preflight

Provision each independent store once (never overwrite an existing journal):
```sh
capacity-dir-custodian provision /etc/garm-dir/dir-custodian.json
capacity-dir-fence provision /etc/garm-dir/dir-fence.json
capacity-dir-intake-broker provision-ca /etc/garm-dir/dir-intake-broker.json
# Pin returned mediation_ca_sha256 into dir-intake-broker.json (with allow_dynamic_commission=true
# and require_continuity=true). The nftables table is supplemental. Only start the broker
# after the independent boundary has been commissioned for the exact allocation.
capacity-dir-intake-broker provision /etc/garm-dir/dir-intake-broker.json
```

Run the strictly read-only readiness gate across both hosts and writer:
```sh
python3 qualification/guardeddir/run_acceptance.py \
  --manifest /etc/garm-dir/acceptance-manifest.json \
  --mode preflight \
  --output /var/lib/garm-dir-acceptance/readiness.json
```

**Expected readiness record (`disposable_installed_readiness`):**
- `"result": "ready"`, `"ready": true`, `"hold_reasons": []`
- `"executed": false`, `"passed": false` (preflight NEVER claims executed or passed)
- Both hosts report `runner_release: "2.338.2"`, `protocol_profile: "github-actions-jit-v2-v1/2.338.2"`, `registration_eligible: true`, `runtime_eligible: true`, `inventory_complete: true`, `live_assignment_certified: false` (live assignment is only proven by actual installed turnover, never API preflight), `mediation_ca_verified: true`, `continuity_required: true`, `continuity_authority_configured: true` (configuration readiness only, with `egress_snapshot_healthy` diagnostic), `workflow_lane: "controlled_test_lane"`, platform custody `ready`, fence `ready`, writer `activated: true, fenced: false, retirement_custody_ready: true`.
- If any hold appears (`unapproved_runner_release`, `runner_release_not_accepted_by_github`, `runner_release_registration_deprecated`, `runner_release_runtime_deprecated`, `github_runners_inventory_incomplete`, `same_name_runner_conflict`, `registered_runner_id_not_found`, `runner_archive_checksum_mismatch`, `controlled_test_workflow_not_active:...`, `mediation_ca_unverified`, `independent_egress_continuity_authority_unconfigured`, `arbitrary_workflows_require_listener_worker_credential_isolation`, `enforced_runner_intake_closure`, etc.), STOP and resolve before enabling any disposable opt-in flag.

---

## 4. Controlled Two-Repo Cap-1 Turnover & Required Evidence

Initialize the manifest-bound observed-outcome template:
```sh
python3 qualification/guardeddir/run_acceptance.py \
  --manifest /etc/garm-dir/acceptance-manifest.json \
  --mode init-outcome-template \
  --output /var/lib/garm-dir-acceptance/observed.json
```

Execute on the two disposable hosts (shared group cap `1`, warm idle `0`, manual stock GARM repo/pool registration, only the pinned controlled test workflows):

1. **Baseline:** Capture `capacity-tier1-writer status`: `activated: true, fenced: false, retirement_custody_ready: true`, `group_runners: 0, pool_a_runners: 0, pool_b_runners: 0`.
2. **A runs & owns the sole slot:** Trigger the pinned test workflow on repo A and repo B. Record:
   - `a_active`: host A, repo A, pool A, exact `allocation_sha256`, `original_sha256`, `request_key`, numeric `runner_id`, `create_claim`, `start_claim`, `broker_commissioned_before_start: true`, `create_count: 1`, `start_count: 1`, `pool_a_runners: 1`, `pool_b_runners: 0`, `group_runners: 1`.
3. **B waits:** While A holds the slot (`a_active.started_at <= observed_waiting_at <= a_release.released_at`), record `b_waiting`: host B, repo B, pool B, `pool_b_runners: 0`, `group_runners: 1`, `host_b_create_count: 0`, `reason: "shared_group_cap_reached"`.
4. **A's actual post-START assignment & completion:** Record `a_job`: numeric `repository_numeric_id`, pinned `workflow_id`, `run_id`, `run_attempt`, `job_id`, exact `runner_id == a_active.runner_id`, `assigned_at >= a_active.started_at`, `completed_at >= assigned_at`, `status: "completed"`.
5. **A's intake seals & settles:** Record `a_intake_fence`: `version: "garm-native-dir-intake-fence/v1"`, `broker_state: "settled"`, `accepted_assignment_count: 1`, `completion_committed: true`, `mediated_egress_verified: true`, `mediation_ca_verified: true`, `continuity_verified: true`, `continuity_digest` (64-hex), the v2 `continuity_version`, `continuity_mechanism`, `continuity_lease_id`, `continuity_enforcement_sha256`, `continuity_started_at` before START and `continuity_through` at or after closure. Retain the two signed envelopes, writer commission and independently enrolled public identity for review. Also record matching `original_sha256`/`allocation_sha256`/`runner_id`/job IDs, `local_settlement_sha256`, `anchor_epoch >= 2`, `closed_at >= a_job.completed_at`, fresh validity window `(0, 10]s`.
6. **A's original process & storage retire:**
   - `a_process_retirement`: matching `original_sha256`/`allocation_sha256`, `stop_claim`, `delete_claim`, `delete_operation`, `delete_outcome: "succeeded"`, `pid_namespace_ended: true`, `cgroup_removed: true`, `stop_count: 1`, `delete_count: 1`, `completed_at >= a_intake_fence.closed_at`.
   - `a_storage_retirement`: matching `original_sha256`/`allocation_sha256`/`delete_claim`/`delete_operation`, `loop_result: "loop_ctl_remove_succeeded"`, `backing_result: "backing_unlinked_and_closed"`, `physical_withdraw_count: 1`, matching `receipt_checkpoint_sha256 == independent_custodian_checkpoint_sha256`, `completed_at >= a_intake_fence.closed_at`.
7. **Exactly one atomic release:** Record `a_release`: matching `original_sha256`/`request_key`, `release_id`, `release_count: 1`, `released_at >= max(process.completed_at, storage.completed_at)`, `post_release_pool_a_runners: 0`, `post_release_group_runners: 0`.
8. **B starts strictly afterward:** Record `b_started`: host B, repo B, pool B, distinct `allocation_sha256`/`original_sha256`/`request_key`/`runner_id`/`create_claim`/`start_claim`, `create_count: 1`, `start_count: 1`, `pool_a_runners: 0`, `pool_b_runners: 1`, `group_runners: 1`, `started_at >= a_release.released_at`.
9. **Mandatory failure injections (on fresh disposable fixtures):**
   - `lost_ack`: Drop an acknowledgement (`spend_ack` / `intake_fence_ack` / `storage_receipt_ack` / `native_create_ack`); verify exact readback recovery (`reconciled_via_readback: true`, `same_operation_id_preserved: true`, `unauthorized_physical_writes: 0`, `false_releases: 0`, `charge_preserved_while_ambiguous: true`, `final_release_count` in `{0, 1}`).
   - `restart_restore`: Restart controller and restore an older writer backup epoch; verify independent generation fence rejects rollback (`current_fence_epoch > restored_stale_writer_epoch >= 1`, `rollback_rejected: true`, `second_physical_attempt_blocked: true`, `unauthorized_physical_writes: 0`, `false_releases: 0`, `charge_preserved_while_ambiguous: true`, `final_release_count` in `{0, 1}`).

On each disposable host, attempt out-of-band direct GitHub access and path creation or rebinding from the guest, broker and owner roles while the original runs. Interrupt the authority and attempt restore/restart and wrong-generation reuse. Verify that an active run with incomplete continuity stays charged even with healthy nftables snapshots, and that an already settled original can recover only its exact retained result. Inspect actual namespace ownership, authority credential access, and retained records. The outcome script checks submitted record shape and ordering. CJ must authenticate the source artifacts and confirm the enforced platform behavior before accepting the result.

Local source checks cover the pinned loopback continuity client, wrong boot/owner/policy and lease restart, broker-only signatures, healthy snapshots with a partial interval, lost authority at START, recovery after independently verified settlement, and one release through the stock provider. The separate stock provider two-repo fixture checks shared-cap reuse. Run `go test -race ./internal/dirintake ./internal/tier1writer ./cmd/capacity-dir-intake-broker` and `python3 -B -m unittest discover -s qualification/guardeddir -p 'test_*.py'`. Neither uses the disposable hosts.

Set `"template_status": "observed_complete"` and verify strictly:
```sh
python3 qualification/guardeddir/run_acceptance.py \
  --manifest /etc/garm-dir/acceptance-manifest.json \
  --mode verify-outcome \
  --evidence /var/lib/garm-dir-acceptance/observed.json \
  --output /var/lib/garm-dir-acceptance/verification.json
```

---

## 5. Operator Rollback (Zero Charge Erasure)

To halt new placements immediately without erasing occupied/ambiguous charges, journals, or running guests:

```sh
deploy/guarded-dir/rollback-dir-scaling.sh \
  --operator-config /etc/garm-dir/writer-operator.json \
  --output-dir /var/backups/garm-dir-rollback
```

This script:
1. Calls `capacity-tier1-writer pause` to stop new grants/placements first.
2. Captures current writer status, charges, and held originals.
3. Leaves occupied/ambiguous charges, running guests, and independent custodian/fence/intake-broker journals untouched for exact reconciliation.
4. Uses supported SQLite backup facilities only (`capacity-ledger backup` on offline/closed DBs — **never** copy a live WAL `.db` file alone).
5. Stops disposable daemons only after placement is paused and journals are preserved; manual repo/pool cleanup stays in stock GARM v0.2.2.

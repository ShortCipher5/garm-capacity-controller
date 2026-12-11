# Guarded Incus `dir` Controlled Live Autoscaling — Operator Runbook

This runbook covers host onboarding, commissioning, disposable installed acceptance, rollout controls, and safe pause/rollback for controlled live shared scaling on Debian 13 / Linux 6.12 / stock Incus 7.0.2 / stock GARM v0.2.2.

See [INSTALL_HANDOFF.md](INSTALL_HANDOFF.md) for the complete exact-head trust-input and capsule assembly checklist.

---

## 1. Fixture Evidence vs. Installed Evidence

Passing mocks, skipped checks, or local Go race tests **never** qualify a host or count as installed acceptance.

| Evidence Class | Command / Source | Proves | Counts as Installed Acceptance? |
| --- | --- | --- | --- |
| `local_go_race_test` | `go test -race ./...` (enforced non-skipped in `.github/workflows/ci.yml`) | Storage custodian lifecycle, DM-linear table validation, exclusion authority continuity & reboot holds, onboarding coexistence logic, rollout allowlists, pause/drain, positive & negative two-repo cap-1 fixtures | **NO** |
| `mock_unit_test` | `python3 -B -m unittest discover -s qualification/guardeddir -p 'test_*.py' -v` | Acceptance runner & verifier reject mocks, skips, missing host capabilities, and out-of-order turnover | **NO** |
| `disposable_installed_readiness` | `qualification/guardeddir/run_acceptance.py --mode preflight` on disposable Debian 13 hosts | Read-only host readiness across onboarding, coexistence, AppArmor/BPF, custodian, exclusion authority, fence, intake broker, and writer (`executed: false, passed: false`) | **NO** (readiness gate only) |
| `disposable_installed_observed` -> `disposable_installed_outcome_verification` | Real two-host, two-repo, cap-1 GitHub turnover + `run_acceptance.py --mode verify-outcome` | Real GitHub job assignment, mediated intake closure, settlement, physical storage retirement, exactly-once charge release, second-repo start strictly after release, plus `lost_ack` and `restart_restore` | **YES** (CJ-owned installed gate) |

---

## 2. Host Setup, Coexistence, and Dedicated-Host Option

Default mode is **`coexistence_scoped`**, which confines only the dedicated guarded-dir slice (`garmdirpilot.slice`) and private daemon/owner AppArmor profiles without imposing a host-wide loop/DM restriction. Existing Incus pools and boot/static loop mounts are snapshotted before and after setup and never modified.

If a host cannot coexist safely without disturbing required services (for example, a conflicting host-wide loop/DM policy or overlapping storage paths), `capacity-dir-onboard` excludes the host (`coexistence_status: "excluded_conflict"`, `dedicated_host_recommended: true`). Do **not** force coexistence or fall back to an unverified `dir` pool; instead provision a supported **`dedicated_host`** runner node (`"host_mode": "dedicated_host"` in `dir-onboard.json`).

1. Build all binaries from the exact reviewed commit SHA (`CGO_ENABLED=1`):
   ```sh
   CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/ \
     ./cmd/capacity-dir-onboard \
     ./cmd/capacity-dir-custodian \
     ./cmd/capacity-dir-exclusion-authority \
     ./cmd/capacity-dir-fence \
     ./cmd/capacity-dir-egress-authority \
     ./cmd/capacity-dir-egress-stage \
     ./cmd/capacity-dir-intake-broker \
     ./cmd/capacity-native-domain \
     ./cmd/capacity-native-image \
     ./cmd/capacity-tier1-writer \
     ./cmd/capacity-protected-boot \
     ./cmd/capacity-ledger
   ```
2. Install scoped AppArmor profiles (`deploy/guarded-dir/apparmor/garm-dir-private-daemon.profile.template` and `garm-dir-capsule-owner.profile.template`) in `enforce` mode and static systemd units (`deploy/guarded-dir/systemd/*.service.template`) preserving mount and service ordering (`local-fs.target` -> `garm-dir-fence` -> `garm-dir-custodian` / `garm-dir-exclusion-authority` -> `garm-dir-owner` -> `garm-tier1-writer-dir`).
3. Run repeatable dry-run first, then apply as root:
   ```sh
   # Dry-run (read-only):
   deploy/guarded-dir/setup-dir-host.sh \
     --onboard-config /etc/garm-dir/dir-onboard.json \
     --output-dir /var/lib/garm-dir-acceptance

   # Apply repeatable setup & verify eligibility:
   deploy/guarded-dir/setup-dir-host.sh \
     --onboard-config /etc/garm-dir/dir-onboard.json \
     --custodian-config /etc/garm-dir-custody/custodian.json \
     --exclusion-config /etc/garm-dir-exclusion-authority/exclusion.json \
     --fence-config /etc/garm-dir-fence/fence.json \
     --output-dir /var/lib/garm-dir-acceptance \
     --apply
   ```
   A failed or interrupted setup leaves `setup-state.json` in `in_progress`/`failed` and keeps the host strictly ineligible (`eligible_for_shared_scaling: false`) with zero fallback to an unverified `dir` pool.

---

## 3. Storage Allocation, Independent Custodian, and Exclusion Authority

1. Reserve and mount one exclusive ext4/loop/dm-linear allocation before guest start. The shipped backend is a **named, single-link, root-owned backing file** created with `O_EXCL` under the commissioned platform boundary (`nativeidentity.DirBackingCustodyClass`), not an anonymous `O_TMPFILE` inode: the deterministic path lets the independent custodian re-verify the recorded (device, inode, mount) identity and positively retire or recover the exact allocation after any process restart, which an anonymous inode cannot re-establish once the allocating process exits.
   ```sh
   capacity-dir-custodian allocate /etc/garm-dir-custody/allocate-spec.json
   ```
2. Provision each independent authority once (distinct Ed25519 seeds & mTLS SPKIs per role, separate `st_dev` outside controller SQLite rollback domain):
   ```sh
   capacity-dir-fence provision /etc/garm-dir-fence/fence.json
   capacity-dir-custodian provision /etc/garm-dir-custody/custodian.json
   capacity-dir-exclusion-authority provision /etc/garm-dir-exclusion-authority/exclusion.json
   capacity-dir-intake-broker provision-ca /etc/garm-dir-intake-broker/broker.json
   capacity-dir-intake-broker provision /etc/garm-dir-intake-broker/broker.json
   ```
3. Inspect durable custody & hold diagnostics at any time (read-only):
   ```sh
   capacity-dir-custodian status /etc/garm-dir-custody/custodian.json
   capacity-dir-exclusion-authority status /etc/garm-dir-exclusion-authority/exclusion.json
   ```
   If storage is busy (`storage_busy`), a surviving descriptor or file mapping pins the original backing (`storage_busy` from the reference/mapping scan), metadata inspection is unreadable or incomplete (`storage_observation_incomplete` — e.g. failed/incomplete `statx` or unreadable `/proc/<pid>/{fd,maps}`), continuity is broken (`policy_continuity_lost`), or a reboot occurred (`boot_id_mismatch_requires_reconciliation`), the custodian holds the charge and reports the exact reason. A crash mid-retirement no longer strands the operation: the journal persists the exact intent, checkpoint phase, withdrawn marker, and classified withdraw failure (`retiring_checkpoint_pending` / `retiring_withdraw_pending` / `retiring_terminal_pending`), and only a `storage_busy` hold resumes the physical chain once the reference clears — every other withdraw class holds the charge for explicit reconciliation (`withdraw_failure_requires_reconciliation`) and never re-runs the destructive syscalls. Reboot alone never settles GitHub work or releases a charge.
4. **Trust boundary and retirement proof**:
   - Continuous exclusion throughout the allocation's lifetime for confined non-platform roles (private `incusd`, container guests, native owner, intake broker, writer, fence, gateway, stock GARM) is enforced by the commissioned platform boundary (enforcing AppArmor profiles denying `<backing_directory>/**`, `/dev/loop*`, `/dev/loop-control`, `/dev/mapper/**`, `/dev/dm-*`; masked `<backing_directory>` tmpfs in a private mount namespace; dropped `CAP_DAC_READ_SEARCH`/`CAP_SYS_RAWIO`/`CAP_SYS_MODULE`; pinned BPF cgroup device filter; root-only `0700`/`0600` ownership). Trusted platform components are the Linux 6.12 kernel, PID 1 (`systemd`), and the root-administered `capacity-dir-custodian`, `capacity-dir-exclusion-authority`, and `capacity-dir-egress-authority` services; unconfined host root outside confined units is trusted and out of scope.
   - The ledger accepts retirement proof only when the signed `nativeidentity.DirStorageRetirement` receipt matches the exact `original_sha256`, `allocation_sha256` (which cryptographically binds the enrolled `device_mapper` identity), current `policy_generation` and `exclusion_policy_sha256`, independent checkpoint, and the exact result triplet: `original_loop_removed_unbound_zero_openers` (positive `LOOP_CTL_REMOVE` of the unbound, zero-opener loop), `original_single_link_removed_and_closed` (link count 1 -> 0 plus the custodian's final close under a conflict-free write lease), and `no_surviving_handle_reference_observed` (point-in-time corroborating scan of `/proc/<pid>/fd` and `/proc/<pid>/maps` immediately before unlink — not a substitute for continuous boundary enforcement — finding no surviving descriptor or `mmap` to the original backing inode, failing closed on any unreadable/malformed table or failed/incomplete `statx`). Unlink, close, or a missing pathname alone are not retirement evidence, and the slot stays charged while any part is unproven.

---

## 4. Repeatable Disposable Acceptance Command

The acceptance manifest must name, for **both** hosts: `acceptance_record`, `owner_config`, `custodian_config`, `fence_config`, `onboarding_config`, and `exclusion_config` (plus the intake broker config). Missing any of them on either host fails the manifest load; a failed, skipped, ineligible, wrong-host, or observation-only onboarding/exclusion result holds that host. Readiness alone never counts as installed turnover.

The manifest also binds installed acceptance to the exact reviewed candidate: `expected_revision` (the reviewed 40-hex source revision) and `binary_digests` (the reviewed SHA-256 of every installed guarded-dir binary). Outcome verification requires the observed `environment.git_sha` to equal `expected_revision` and every observed installed binary digest to equal the reviewed manifest digest, and binds each host's observations to the original allocation and the actual writer placement/release receipts and the custodian terminal receipt (`controller_receipts`). A stale or mismatched build, an incomplete receipt binding, or a fixture presented as an installed result never qualifies. The verification report records that the installed topology passed; it is separate from any proof that CI ran.

Run strictly read-only readiness across both disposable hosts and the writer:
```sh
python3 qualification/guardeddir/run_acceptance.py \
  --manifest /etc/garm-dir/acceptance-manifest.json \
  --mode preflight \
  --output /var/lib/garm-dir-acceptance/readiness.json
```

Initialize and verify the observed two-host, two-repo, cap-1 turnover outcome (after executing real GitHub jobs plus `lost_ack` and `restart_restore` injections):
```sh
python3 qualification/guardeddir/run_acceptance.py \
  --manifest /etc/garm-dir/acceptance-manifest.json \
  --mode init-outcome-template \
  --output /var/lib/garm-dir-acceptance/observed.json

# After filling observed runtime evidence and setting template_status="observed_complete":
python3 qualification/guardeddir/run_acceptance.py \
  --manifest /etc/garm-dir/acceptance-manifest.json \
  --mode verify-outcome \
  --evidence /var/lib/garm-dir-acceptance/observed.json \
  --output /var/lib/garm-dir-acceptance/verification.json
```

---

## 5. Rollout Controls & Safe Pause / Rollback

- **Explicit allowlists**: `guarded_dir_rollout` in `tier1-writer-dir.json` (and `dir-intake-broker.json`) enforces sorted numeric `allowed_repository_ids` and `allowed_workflow_ids`. Unqualified hosts, non-allowlisted repositories or workflows, and `allow_arbitrary_shared_workflows: true` are hard-rejected.
- **Observation vs. Commissioned Live**:
  - `mode: "observation_only"` is for setup and troubleshooting only (denies new admissions while preserving status, drain, and reconciliation).
  - Once hosts pass onboarding and acceptance (`eligible: true, commissioned: true`), setting `mode: "commissioned_live"` makes live autoscaling the normal behavior for admitted hosts and approved workloads.
- **Pause / Rollback (zero charge erasure)**:
  ```sh
  deploy/guarded-dir/rollback-dir-scaling.sh \
    --operator-config /etc/garm-dir/writer-operator.json \
    --output-dir /var/backups/garm-dir-rollback
  ```
  This pauses new admissions immediately (`capacity-tier1-writer pause`) while preserving all existing charges, allowing in-flight originals to safely drain, settle, retire storage, and release exactly once, and never copying a live SQLite WAL `.db` file directly.

## Fleet console and disposable upgrade

Use an immutable checkout of the reviewed candidate. Record the full commit with
`git rev-parse HEAD`, the writer generation, activation lineage, kernel, Incus
and GARM versions and SHA-256 of each built binary. Keep both hosts and both
repositories disposable. Use dedicated repo pools and numeric workflow
allowlists. Bring independently commissioned custody, owner, fence, broker
and monitor identities through their original enrollment paths.

1. Build the React assets using Node 22.12+ in `web/` with `npm ci`
   and `npm run build`. Install the contents of `dist/` as read-only files.
   Build `capacity-tier1-writer`, `capacity-dir-lane-provisioner` and the
   other guarded binaries from the same revision. Use the API and safe setup
   sequence above to inspect a prepared host, verify the connector, enroll
   disabled, then review its capacity before commissioning.
2. Use the existing Add Server and stock registration handoffs. Verify each
   original receipt and numeric repository before assigning the two pools.
   Create the shared group and size profiles before activating its scopes.
   The active settings editor accepts changes within the commissioned routes.
   A revised profile leaves an existing immutable pool recipe at its captured
   revision until an independently reviewed mapping is enrolled.
3. For the fleet view, add `fleet_dashboard` to the writer service config
   and pass `--allow-fleet-dashboard` in addition to its already approved
   serve options. Run one canonical writer. The dashboard reads that writer's
   ledger. The following paths are illustrative.

   ```json
   {
     "fleet_dashboard": {
       "listener": {
         "listen": "127.0.0.1:9044",
         "token_file": "/etc/garm-tier1-writer/fleet-read",
         "assets": "/usr/share/garm-capacity/web",
         "tls": {
           "ca": "/etc/garm-tier1-writer/fleet-ca.pem",
           "certificate": "/etc/garm-tier1-writer/fleet.pem",
           "key": "/etc/garm-tier1-writer/fleet.key"
         }
       },
       "write_token_file": "/etc/garm-tier1-writer/fleet-write"
     }
   }
   ```

   Use secure owner-only credential files. Each bearer token contains 32 random
   bytes encoded as 64 lowercase hexadecimal characters. Use distinct fleet
   read, fleet write and job-dashboard tokens. Omit `write_token_file` for a
   read-only console. Access the loopback listener through the operator's
   private channel and verify its TLS identity. For edits, the operator's
   browser must present the already enrolled operator client certificate
   during TLS negotiation. The UI requests the separate write token for
   each change. A stale writer generation holds publication and writes.
4. Review the ledger overview, host observations, group limits, runner-size
   mappings and workflow coverage. A fresh snapshot alone does not qualify
   host effects. Verify the readiness manifest and both host identities using
   the installed procedure above. For unattended acceptance start with no
   ready allocation on either host. Queue A, B, A across the two repos at
   cap one. For each job retain its numeric job/run/attempt, original stock
   runner, profile revision, physical host, generation, reservation, start,
   intake closure, storage retirement, unique release and the next admission.
   Check the ordering and absence of a second physical create. Repeat with
   simultaneous differently sized jobs and a multi-slot ceiling. Exercise a
   stopped host, pause/drain, writer and provisioner restart, lost ACK and a
   withheld retirement receipt. The existing pilot outcome verifier covers
   the original two-host evidence; retain the extra third-job and mixed-size
   evidence for independent review.
5. For an upgrade, pause new admissions and stop the lane pollers. Let active
   jobs settle and inspect held reservations, original receipts and writer
   operation IDs. Record existing binary digests, configs, scope hashes and
   lineage. Verify clean shutdown and preserve all separately journaled host
   custody and authority history. Take a consistent SQLite snapshot using
   the supported backup procedure for the exact schema. Keep copies outside
   the live writer and host restore domains. Test read-only recovery on a new
   disposable path. Never overwrite the live database with an archive.
6. Stage binaries and UI assets together, check configuration and start
   observation first. Confirm the same activation, original charges, scoped
   repo/pool bindings, identity and receipts before resuming. On failed
   checks return to pause, preserve the new evidence, and follow the
   rollback script and writer fencing procedure. Reverting binary files
   requires schema and journal compatibility. If compatibility or
   post-backup history is uncertain, keep the original writer fenced and
   the capacity charged. A disposable restore is not approval to activate
   a historical ledger.

[Writer migration and fencing](../../docs/tier1-production-writer.md) ·
[SQLite backup and restore](../../docs/backup-restore.md) ·
[Unattended lane configuration](../../docs/unattended-replenishment-916.md)

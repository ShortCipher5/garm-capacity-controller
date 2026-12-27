# Guarded Incus `dir` Controlled Live Autoscaling — Operator Runbook

For a manual Actions trial see [Installed A → B](INSTALLED_PAIR.md). It is separate from three-job and failure-injection acceptance.

Review the [commissioning handoff](../../docs/commissioning-handoff.md) and [console handbook](../../docs/operator-handbook.md) first. The #907 issue closure did not authorize dispatch or satisfy the installed cases below.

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
| `disposable_installed_observed` -> `disposable_installed_outcome_verification` | Real two-host, two-repo, cap-1 GitHub turnover + `run_acceptance.py --mode verify-outcome` | Real GitHub job assignment, mediated intake closure, settlement, physical storage retirement, exactly-once charge release, second-repo start strictly after release, plus `lost_ack` and `restart_restore` | **YES for the two-job pilot** (CJ authenticates the artifacts) |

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

The manifest also binds installed acceptance to the exact reviewed candidate: `expected_revision` (the reviewed 40-hex source revision) and `binary_digests` (the reviewed SHA-256 of each of the six binaries required by that verifier). Outcome verification requires the observed `environment.git_sha` to equal `expected_revision` and every observed installed binary digest to equal the reviewed manifest digest, and binds each host's observations to the original allocation and the actual writer placement/release receipts and the custodian terminal receipt (`controller_receipts`). A stale or mismatched build, an incomplete receipt binding, or a fixture presented as an installed result never qualifies. The verification report records that the installed topology passed; it is separate from any proof that CI ran.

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

The disposable operator owns this gate. Use one private evidence directory per
candidate and one subdirectory per run. Keep raw receipts, the ledger copy and
authenticated API responses in access-controlled storage. Post the commit,
CI links, case outcomes and a restricted evidence reference to #919. Preserve
the original bytes when producing a redacted copy for review.

### Choose the guarded fleet topology

By default each guarded server can run one live allocation at a time. Size the shared
runner limit using the number of eligible physical servers and the available
CPU, RAM and disk after headroom. Each additional pool on the same server
competes for that server’s slot. Routes on the same host use its commissioned
native domain policy. Each pool has its own birth scope, inventory of original
generations and retirement journal.

For two repositories with failover to either of two servers, commission four
stock pools, one for each repository and server pairing. Give each pair for
the same repository compatible job labels and a supported image. The
disposable renderer’s `--four-routes` example exercises this mapping.
The default two-pool example assigns each repository to its own server. Both
examples use a shared group budget.

Set minimum idle to zero for guarded pools. A guarded allocation needs a
verified queued job from an approved workflow. Ordinary stock pools support
warm idle subject to their configured capacity. Enabling a pool on the
active writer requires a previously commissioned scope. To add a server,
repository or pool after activation without restarting the writer, stage a
bundle in `fleet_dashboard.enrollment_dir` and use **Repositories →
Commissioned pools → Add server, repository & pool after activation**. The new
host joins paused and its pool starts at zero runners; admission readiness
resets until a fresh complete inventory covers every host. To retire a scope,
pause its repository, drain and retire its runners, wait for zero retained
charges and released lanes, then use **Review drain & detach**. Historical
profiles, domain bindings, job records and audit events are preserved.

### Concurrent dir pools

This configuration is for isolated qualification only. It requires a new
activation with `concurrent_dir_pools` set to true and independently
commissioned birth scopes for every pool. The default remains false.
Raising a runner cap or adding a pool cannot change the activation mode.
The four-route example alone does not enable concurrency.

Use pool-scoped journal keys from epoch one on both the provisioner and
birth service. Commission one distinct owner, domain, original request,
generation fence and custody journal per pool. Sibling scopes must describe
the same host, boot, onboarding record and backing directory. They must use
distinct backing files, devices, filesystems and mounts. Preserve one complete
physical inventory across all siblings and the shared backing free-space floor.
Each pool has one live lane, even when the configured stock maximum is higher.
Use separate pools for simultaneous jobs. The writer retains all shared
limits, including group and size limits, across these pools.

For separately reviewed [unregistered preparation](../../docs/stock-idle-eligibility.md),
pin each eligible pool’s dedicated host public key in the activation and
its matching seed file in that pool’s birth service. Require a pinned
writer lineage. Run the birth service with its socket available before
the first poll. Socket activation on the first job alone delays preparation.
Only raise the prepared minimum after verifying the enrolled scope,
storage floor and matching host process. Keep stock minimum idle at zero.
Before rollback or detach, set the prepared minimum to zero and retain
the original writer, allocator, birth service and journals through signed
withdrawal. An unconfirmed preparation still uses a slot.

In **Fleet inventory**, compare the original dimensions of reserved lanes
and lanes already transferred to grants or runners. These charges do not
measure usage. Check the original request and retirement receipt on each
job. A failed or ambiguous operation continues to occupy its own lane.
A recent placement refusal reports the first binding constraint at the time
of the request. The queue may have changed since then.

Never edit an activation or replace an index in place. An existing
host-exclusive ledger keeps its original constraint. For rollback, pause
admission, drain stock intake, and retain the matching writer and journals
until every outstanding original has an authoritative disposition. An older
writer cannot resume a concurrent ledger. Preserve the ledger with a
consistent SQLite backup and reconcile physical inventory before resuming.
A snapshot predating live allocations cannot prove their absence.

For local browser verification, build the web client, then run
`GARM_TURNOVER_BROWSER_ASSETS="$PWD/web/dist" go test -race -count=1 -run '^TestConcurrentCommissionedPoolsPreserveSiblingCharges$' ./internal/tier1writer`.
The fixture uses loopback authorities. Installed proof requires separate
authorization under #907. ZFS requires its own qualification under #892.

Allow free space beyond the configured backing floor. The grant check
reads available ext4 space **after** preallocation and also requires room
for the candidate and existing logical disk charges. A tight filesystem can
pass allocation and then hold a grant. Keep the original charge, restore
physical headroom and reconcile. Include this case in the disposable test.

For host or repository additions follow the [active reader and gateway
handoff](../../docs/guarded-dir-scaling.md#refresh-gateway-and-host-demand-without-a-restart).
Upgrade writer and host birth clients together. The new birth client reads
the scoped lane authority endpoint. An older writer without that endpoint
holds new generations until both components agree.

### Pin the installation

Obtain the full 40-character SHA and exact-head CI run URLs from the reviewed
candidate in #919. Compare it independently with the following output from
the clean checkout used to build the installation. A branch or PR head can
move between qualification and rollout.

```sh
set -eu
test "$(git rev-parse HEAD)" = "$REVIEWED_SHA"
test -z "$(git status --porcelain)"
git rev-parse HEAD
go version
node --version
```

For each machine and role, retain its build artifact manifest and the result
of `sha256sum -c` against that independently reviewed manifest on the machine
that loads it. Record the digest of the installed `web/dist` file tree, every
executable named by an effective service unit or helper, the stock GARM
provider, Incus image fingerprint, approved Actions runner archive, rendered
units, AppArmor/BPF policy and public configuration. Inspect the running
process executable and effective unit after restart. Keep credential values
and private keys out of these records. The legacy manifest accepts exactly
the six binary names in `run_acceptance.py:REQUIRED_BINARIES`. Keep the
additional inventory, including the lane provisioner and lane birth service,
with the unattended run.

Use two disposable Debian 13 hosts, Linux 6.12, cgroup v2, outer and inner
ext4, stock Incus 7.0.2, GARM v0.2.2 and the approved runner 2.338.2 archive
for each host architecture. Record host/boot and physical device identities,
clock synchronization, a sample UTC offset/error bound for each host, the
writer activation lineage, generation, qualification ID and controller ID.
The two private GitHub repositories need distinct stock pools with allowlisted
numeric repository and workflow IDs. Install storage, host inventory,
independent process/custody/egress and dry-run checks on both hosts using
the earlier sections and the linked handoff. Map each signer to its enrolled
public key, mTLS leaf and service principal. Verify journal separation from
the writer restore domain. Record the operator, independent reviewer, UTC
test window, job URLs and approvals for these disposable resources.

1. Build the React assets using Node 22.12+ in `web/` with `npm ci`
   and `npm run build`. Install the contents of `dist/` as read-only files.
   Build `capacity-tier1-writer`, `capacity-dir-lane-provisioner`,
   `capacity-dir-lane-birth` and the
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

   Set optional `fleet_dashboard.commissioning_console_origin` to the HTTPS
   origin of your protected setup gateway. The fleet console links to its
   Add Server workflow. Authenticate afresh on that gateway. Complete original
   host/pool commissioning before initial writer activation. An active writer
   can edit policy within its commissioned scopes and enroll additional staged
   scopes from `fleet_dashboard.enrollment_dir` (see [Ledger management UI](../../../docs/admin-ui.md#expanding-and-contracting-an-active-fleet)).

   Use secure owner-only credential files. Each bearer token contains 32 random
   bytes encoded as 64 lowercase hexadecimal characters. Use distinct fleet
   read, fleet write and job-dashboard tokens. Omit `write_token_file` for a
   read-only console. Access the loopback listener through the operator's
   private channel and verify its TLS identity. For edits, the operator's
   browser must present the already enrolled operator client certificate
   during TLS negotiation. The UI requests the separate write token for
   each change. A stale writer generation holds publication and writes.

### Start an unattended deployment with no staged allocations

Use this sequence for a new v32 runtime ledger. The manual pilot in §3–4 uses
pre-enrolled physical allocations. For unattended operation, the host, stock
and writer roles establish their identities before any backing file exists.

Initialize the v32 ledger with `capacity-ledger initialize --destination "$LEDGER" --identity-file "$IDENTITY" --policy "$INITIAL_POLICY"`. For a new site the reviewed initial policy supplies the global budget, `max_observation_age_ns`, and explicit empty JSON objects for `hosts` and `pools`. Set `commissioning_only: true` in the protected gateway configuration and start `capacity-gateway` with `--allow-experimental-management` and `--allow-experimental-onboarding-probes`. Configure the guided enrollment targets and their protected transports. Add the independently scoped stock registration and host setup configuration and required role flags when those operations are used. Leave the provisioning and monitoring flags off and omit provider host and pool routes.

Restart the commissioning gateway with the same database, independent identity, management journal and pinned connections. Read the authenticated overview and reopen the original registration and prepared-route receipts. Repeat discovery for any unconsumed host review. Hosts and prepared routes keep their recorded limits through restart. Stop the commissioning process before step 4. The activated ledger then belongs to the new writer.

1. **Prepare each host.** Install the reviewed system binaries, the host's
   machine-identity digest, original native certificate and protected key,
   pinned read-only commissioning credentials, restricted birth client and
   independent fence, owner, custody, exclusion, intake, guardian and keeper
   credentials. Provision the protected paths, separate authority media and
   kernel enforcement described in the installation handoff. Replace the
   renderer's disposable machine and endpoint values with the site enrollments.
   Run the following on each approved host, using the installed configurations.

   ```sh
   capacity-dir-onboard setup-birth --apply "$HOST_ONBOARD_CONFIG"
   capacity-dir-lane-birth check "$HOST_BIRTH_CONFIG"
   ```

   Retain the `commissioned_for_birth` record for the current boot. Enable
   the reviewed read-only initial commissioning unit and the independent
   generation service units. The root birth service accepts local requests
   through its UID-checked socket. The initial commissioner answers the
   separate read-only observer's mTLS challenge; a host's native, stock
   and runner identity are checked separately when its first allocation is born.

   In the generation fence configuration, `writer_enrollment_holds` lets
   the primary writer reader hold the exact `generation_import.scope.request_key`
   while the writer records the first physical enrollment. Use the writer's
   dedicated certificate for `reader_spki_sha256`. The fence serializes this
   hold with native generation changes and binds each hold to its caller.

2. **Prepare each stock pool on v32.** In Add Server, complete the
   guided readback and inactive enrollment for each physical host. For each
   repository, use its original host's protected recipe to review and confirm
   native registration once. Save its returned repository UUID and original
   registration ID. Stage its disabled stock GARM pool using the reviewed
   positive pool template.

   For failover, configure the repository's second host in the protected
   `admin.native_repository_scopes`. Leave
   `guided_stock_pool_stage.pool_recipe_id` empty on the original recipe.
   Give the second recipe its own stable UUID in that field. Bind it to the
   same registered repository, forge, controller and native registration
   authority, with the second host's enrolled target ID, host ID, credential
   reference and reviewed pool template. In Add Server select that target and
   repository. Read the original native registration, review and confirm the
   disabled stock pool stage, and retain the second returned pool UUID and
   stage ID. After an interrupted confirmation, read the original stage
   status before proceeding. A legacy repository with an original pool preparation
   receipt can add a second pool. An older association that records only the
   repository and pool lacks the original registration evidence required for
   a second host. Keep its existing route and use a separately approved
   commissioning window for the additional capability.

   In **Manage repositories → Inspect repository lifecycle**, select each
   **Commissioned pool on server** in turn. Choose **Record inactive pool
   link**, then **Prepare new pool for writer activation**. Check the host,
   returned pool UUID, original registration ID, stage ID, template and
   resource budget before confirming. Save each `stock_handoff.prepared_route`
   object with its pool UUID and positive audit sequence. Repository and pool
   runner limits start at zero. Use the shared-group and size-profile editors
   to bind each real repository, pool and host to its reviewed runner size.
   The two-host failover example has two original repository registrations,
   four independent pool stages and four pool receipts. For a one-slot gate,
   all four routes belong to the same one-runner group.

3. **Record each first-birth scope.** Use the per-route
   `prepare-dir-birth.json`. In the four-route rendering, look up
   `prepare_config` in `four-pool-routes.json` by physical host, repository
   and pool UUID. Each file combines the host's read-only commissioning
   observer configuration, the independently authenticated managed stock
   reader, the existing size profile, protected native policy, and matching
   stock-provider authority. Verify its provider, real pool UUID, host,
   image fingerprint, Incus profiles and resource size against the approved
   site and current stock pool. Use the v32 broker-profile registration
   recipe with purpose `prepare_first_birth`, or use the offline CLI while
   the v32 runtime owner has stopped and released its ledger. These paths
   perform live reads of both independent services and return `Tier1BirthScope`.
   A UI response wraps the original receipt in `birth_scope`.

   ```sh
   capacity-ledger prepare-dir-birth-scope --check-config --config "$BIRTH_RECIPE"
   capacity-ledger prepare-dir-birth-scope --source "$LEDGER" \
     --identity-file "$IDENTITY" --config "$BIRTH_RECIPE" > "$HOST_BIRTH_RECEIPT"
   ```

   Repeat for each route and retain the original receipt. If an acknowledgement
   is lost, repeat the same preparation. Setup output, certificate paths,
   guessed fingerprints and a stock pool name cannot supply an enrollment receipt.

For the separate two-repository prospective pilot with two already
registered, manually staged stock pools, the operator can prepare only a
dormant first group without synthesizing guided stage receipts. On this variant, use `capacity-ledger initialize --policy PRIVATE`
with the two exact disabled host budget rows and the two stock pool UUID
budget/host associations in its initial `admission.Config`. These are local
policy coordinates only: this initializes no enrolled physical hosts, stock
ownership, broker policy, native identity, or readiness. Create the reviewed
runner size profile through the v32 management profile operation, and then
run the original two `prepare-dir-birth-scope` commands. Do not begin with
empty host/pool budget maps as in the guided-add-server example above.

Both pools
must still be disabled (stock maximum one, explicit minimum idle zero), both
ledger hosts disabled, both host inventories positively empty, and both
original prospective scopes persisted as above. The ledger must be new,
unactivated v32, with exactly the two scoped hosts/pools and no prior
groups, native bindings, allocations, reservations or charges.

On the private read-only managed writer with exact fixed scopes, set
`dormant_stock_v0_2_2_sha256` to the independently reviewed **executable**
SHA-256 from the verified official Linux amd64 release
(`88999c32ae07b2be450cdd467c8925721951da1c1d51813f932c663c6e4a37d9`).
Do not use the tarball or Docker image digest. The dormant API measures the live stock executable against that
pin before and after collection, accepts only an unpaginated explicit
empty raw controller collection, and never filters or exposes runner rows.
Only this measured adapter interprets the documented v0.2.2 omitted zero
boolean/min-idle values; it emits the resulting explicit values. Keep
normal stock reporting unchanged.

Use a private recipe with keys `controller`, `stock_garm_v0_2_2_sha256`
(the same independently pinned executable digest), `stock` (the pinned managed
read endpoint, `server_spki_sha256`, and reader `tls`), and exactly two
`lanes` entries (`commission` = the identical host reader from that
pool's prospective birth recipe, `inventory` = the separate dedicated
physical inventory reader with that same host and site pin, and `provider`
= its stock provider name). Each physical reader has a distinct reviewed
server SPKI and canonical HTTPS origin in this private recipe; these are
not ledger enrollments. The command re-reads both signed commissions,
both pinned empty host inventories and the managed stock pools and instances.
It derives, rather than accepts, the policy: one root group with shared cap
one and all repository/pool maximums, minimum idle and minimum prepared
at zero. Retain its exact receipt JSON in the protected evidence store; its
canonical receipt digest is recorded in the same ledger transaction.
No readiness, host enablement, route mutation, stock mutation, grant or
birth is requested or authorized.

```sh
capacity-ledger prepare-dir-dormant-group --source "$LEDGER" \
  --identity-file "$IDENTITY" --config "$DORMANT_RECIPE" \
  --allow-prospective-dormant-group > "$DORMANT_RECEIPT"
```

After the normal active writer verifies both independent empty hosts again,
use its scoped operator policy controls to enable the exact enrolled hosts
and raise the two repository/pool limits to one. Keep the shared group at
one and minimum idle at zero. Recheck active readiness after the host
change before enabling the disposable stock pools and dispatching. This
initialization does not apply to the fixed preallocated #907 acceptance
lane, nor replace the later A1 → B → A2 unattended qualification.

4. **Migrate and activate the same ledger.** Stop its v32 owner and take
   a consistent backup with its matching independent identity. Preserve
   the site-reviewed activation version, writer authority, controller,
   lineage, qualification and distinct gateway, allocator and operator TLS
   leaf pins. For an all-prospective group, use empty `owners` and `scopes`
   arrays. Put the original first-birth receipts in `birth_scopes` and each
   applicable original `{pool_id,sequence}` in `prepared_stock_routes`.
   Keep the immutable site evidence and protected activation file together.

   ```sh
   capacity-ledger migrate-tier1-active --source "$LEDGER" --identity-file "$IDENTITY"
   capacity-ledger activate-tier1-active --source "$LEDGER" \
     --identity-file "$IDENTITY" --activation "$ACTIVATION"
   ```

5. **Observe the first demand.** Start the one canonical writer, its approved
   gateway and the enrolled host provisioners. Complete the reviewed active
   policy controls. Have the site-authorized GARM administrator enable each
   approved returned stock pool through the native GARM API with `min_idle=0`.
   Verify each enabled state, UUID and repository with the enrolled stock
   reader. Check the canonical inventory from both pinned host readers and
   authenticate the current boot against each host's commissioning receipt.
   Queue a disposable approved job and capture its first reservation with the
   selected pool, host, workflow job ID and frozen size. The selected host
   must verify the reserved key, create the protected native generation and
   present real owner, fence, custody, intake and stock evidence before a
   grant. Confirm competing pools remain held at cap one until the first
   original's positive retirement evidence and ledger release appear. Check
   the second host's first birth after that release. Continue with the
   installed three-job acceptance below.

### Qualify the dedicated physical inventory reader

Use `hosts/<physical-host>/dir-onboard-lanes.json` for the unattended
host setup. The physical reader covers the whole dedicated machine across
all commissioned pools. An existing host-wide Incus daemon, VM manager,
unrelated attached loop device or unknown workload keeps the host held.
The coexistence pilot retains its separate onboarding file.

1. Install the per-physical-host `roles/inventory/inventory-lanes.json` as
   `/etc/garm-dir-inventory/config.json` and the supplied
   `garm-dir-physical-inventory.service` unit. Keep all enrolled pool routes
   together in that file. Install the writer's dedicated inventory reader
   leaf and server SPKI, and the host reader's separate current-fence and
   custody-status leaves. Install the original native owner's public receipt
   key. The inventory service reads host procfs, sysfs and original journals
   in PID 1's PID and mount namespaces. Place each route's empty root-owned
   birth, storage reservation and public handoff directories before first
   commissioning. Create the commissioned capsule slices through systemd and
   retain them when empty so `cgroup.events` positively reports zero.
2. Discover the fixed service baseline on the clean dedicated host after
   installing and starting its reviewed background services. Temporarily
   override the inventory unit's `ExecStartPre=` and `ExecStart=` with empty
   assignments and set its start command to
   `/usr/libexec/garm-capacity/capacity-dir-lane-birth inventory-discover /etc/garm-dir-inventory/config.json`.
   Use `Type=oneshot`, `Restart=no` and
   `StandardOutput=file:/etc/garm-dir-inventory/discovered-services.json`
   for this run. Start the unit in its own cgroup using the approved
   commissioning marker. Review the returned executable, SHA-256 and exact
   cgroup against installed package manifests and the effective service
   units. Exercise the qualified host service lifecycle and include measured
   entries for intermittently active reviewed services. Copy the reviewed
   array into `system_services`. Discovery never changes capacity or approves
   its own output. The fixture contains only an example PID 1 digest.
3. Remove the discovery override, reload systemd, set `enable_inventory`
   after commissioning, and run `capacity-dir-lane-birth inventory-check
   /etc/garm-dir-inventory/config.json`. Start the physical reader and verify
   that the writer's reconciliation lists the correct boot and every host.
   A service restart with its reviewed executable and cgroup may change PID.
   A new executable or scope, kernel read error, foreign backing or partial
   generation keeps admission held pending a fresh complete sample.
4. Capture the empty host inventory, the original charged Incus instance and
   the physical withdrawal before ledger release. A withdrawn original
   requires the retained native PID exit, the storage keeper's terminal
   checkpoint and the original delete identifiers. The writer continues
   accounting for that charge until it verifies its ordinary release chain.
   Save a separate sample after the signed writer terminal reaches the
   immutable handoff, including a restart without subsequent queued work.

### Commission and capture baseline

Through Add Server, inspect both hosts, complete the prerequisite/connector
handoff and resume an interrupted setup. Link both repositories and verify
their stock pool IDs and original registration receipts using authenticated
stock reads. Create the shared group, profiles and immutable profile/pool
mappings. Save the preview, applied policy revision, actor role, resulting
audit entry and any rejected stale edit. Check permitted writes with the
enrolled operator certificate and separate write token. A reader-only
session must be able to inspect the same state and must receive a refusal
on a management write. Exercise host and repository pause, drain and resume,
safe unlink/detach dependency refusals while work exists, and operator
removal of the disposable bindings only after originals have settled.

Run the pilot procedure in §4 separately with its own output directory and
record the actual preflight holds, candidate SHA and verification output.
Its verifier checks the observed two-job record. The unattended cases below
use the lane configuration with zero ready allocations. Archive the rendered
`tier1-writer-lanes.json`, host lane configuration digests, gateway
`guarded_dir_lane_pools`, current enrollment and verified case-specific
policy revision. Run `capacity-dir-lane-provisioner check CONFIG` and
`capacity-dir-lane-birth check CONFIG` on each host. Verify the protected
birth socket's enrolled non-root provisioner UID, root-owned platform
configuration, current writer reservation and independently committed fence.
Capture how the owner, custodian, exclusion and intake services consume
that exact generation and how the independent egress path binds it. Follow
the installed continuity gate for the selected attachment. A missing
producer or unqualified attachment blocks the affected case. Save its
classified hold and leave the slot charged if capacity was reserved.
Inspect both host journals and the writer before releasing
the first demand. Show zero warm idle, zero staged lane replacements, zero
charged runners, an empty work queue, and independently qualified custody
and egress for the host roles. Capture host inventory and headroom and
GARM pool/runner inventory on both sides. Every later original must be
traceable to an actual writer reservation *before* the host births storage.
Manual per-job allocation, preloading replacement owners or substituting a
fresh identity after a failed phase invalidates this run.

### Exercise and verify the installed cases

| Case | Operator action | Required observation |
| --- | --- | --- |
| A1 → B → A2, shared cap one | Submit an allowlisted job to repository A. Queue B while A1 owns the slot, then queue A2 while B owns it. Each job must finish on the intended registered host/pool. | Archive three completed GitHub job URLs, three distinct original registrations, physical creates/starts, signed retirement chains and unique releases. Check B's first reservation follows A1's release and A2's follows B's release. No provisioner creates in the waiting interval. A2 uses a fresh generation on the first host. Both pools and the group finish at zero. |
| Concurrent mixed sizes and multiple slots | On the same commissioned topology configure two slots and two differently sized profiles. Start one job of each size concurrently across repositories. Queue a third request that exceeds a configured constraint while both are active. | Record actual overlap, policy/profile revisions and per-host, per-pool and group charges before/during/after each change. Compute totals in CPU millis, RAM MiB, disk MiB and runners. Show both original screen and ledger observations, the binding headroom/limit, the wait reason, no duplicate charge at reservation-to-placement transfer and admission only when the remaining budget fits. |
| Independent limits | Exercise constrained host headroom, a group ceiling and the applicable repository/profile runner maximum one at a time. Use competing approved work to exercise the configured priority/weight and minimum-idle rule where available. | Record config, eligible set, decision reason and resulting allocation for each case. Preserve physical headroom and any already running job when a limit is reduced or a higher priority arrives. A policy or metric the candidate cannot apply is an uncovered item. |
| Unavailable host, pause and drain | With two hosts eligible, withdraw the disposable host's availability or current observation. Pause new placements during work, then drain an occupied host or repository. Resume after reconciliation. | Capture refusal/alternate eligible placement and the original job's completion. The writer retains unresolved charges. Existing idle registrations may still take work until authenticated stock drain completes. Verify the new placement after a successful resume. |
| Lost acknowledgement, restart and blocked retirement | On the authorized disposable setup interrupt a reply after the independent effect commits, restart the writer and one provisioner from their durable stores, and withhold an original terminal storage receipt. Restore the same approved evidence path. | Compare operation ID, physical birth and writer reservation before/after replay. Demonstrate one allocation and one permanent charge. The competing job stays queued through restart and withheld proof. After exact reconciliation observe a single release, successor eligibility and a replay that adds zero release rows. |
| Independent role boundaries | Run the installed owner, guest, broker, writer and non-root provisioner role checks for device/storage exclusion, mediated intake, generation fencing and original settlement. Exercise authority outage, incomplete continuity, stale original and lost receipt, using the procedures in INSTALL_HANDOFF.md. | Record each role, operation, expected decision and direct result against the original namespace/device/generation. Startup or retirement that lacks current independent evidence must hold. Keep distinct signatures from the actual owner, custodian, independent exclusion, fence and egress authorities. |

For A1, B, A2 and each mixed-size job retain the following evidence in its
own folder. A screenshot alone cannot show chronology across independent
roles.

| Record | Collect from the original authority |
| --- | --- |
| Job and attempt | Use the approved GitHub reader to fetch the numbered run attempt and its jobs. Save the source, owner/repo, repository numeric ID, workflow ID, run ID, attempt number, job ID, status, runner ID/name, timestamps and authenticated attempt/job HTML URLs. Match the exact job and runner after a retry and after runner deletion. Keep the stock GARM repository UUID, pool ID, provider, registration and instance record. |
| Allocation | Capture writer reserve/grant/placement and host birth/enrollment receipts with controller, group, host, pool, boot/domain/owner generation, original and allocation SHA-256, lane request key, charged stock request key, immutable profile revision, resources and decision sequence. Staged and consumed request keys can differ. Join by allocated original and stock command. |
| START through release | Retain physical CREATE/START claims and operations, single assignment, authenticated completion, broker settlement and independent continuous egress checkpoint, STOP/DELETE claims, owner's terminal and custodian's signed storage retirement plus independently retained policy/checkpoint. Capture one release row and its unique writer audit sequence, digest and UTC release time. Use writer sequence for ordering decisions when UTC precision overlaps. Record successive signed journal heads and host observations that rule out an extra physical create. |
| Fleet metrics | Capture server identity, signed source, sampling interval, UTC timestamps, age, units and history for CPU/load, RAM used/available, disk used/free and supported I/O/pressure. Compare a reading with a contemporaneous read on that enrolled host. In the console exercise fresh, aging, unavailable and recovered sources. Record reserved totals separately from measured values, and provisioning, active, idle, draining, held and released counts against ledger/GARM. |
| Workflow analytics | While queued/running and again after retirement inspect the exact job links, profile and host. Exercise all five filters (repo, workflow, host, runner size and UTC date). Record queue wait/coverage, execution duration, mean/p50/p95 and their counts. Compare exact-job CPU average/peak and RAM average/peak with the retained original cgroup series, its units, number of accepted intervals and covered execution time. Allow sufficient runtime for multiple samples. Record direct disk I/O only where a collector attributes it to this original. Record unavailable/partial coverage and the sizing rule's applicability. |
| Operator evidence | Retain a private transcript of approved readbacks and decisions, and the correlated action log. Track each case as passed, failed, blocked or unsupported, with exact artifacts, reason, residual charge and reviewer. Preserve denial and restart receipts. Document the stock credential handoff, timestamps and recovery outcome without storing credentials in the report. |

An installed reviewer independently verifies the GitHub read, stock
registration, constructor, current pins and signed host receipts. Use the
offline check below on all three cap-one originals and both overlapping
mixed-size originals. Sign off the separately observed installed cases in
#919 only after checking the actual sources.

### Verify the archived original receipts

On a trusted Linux operator workstation use the standalone, consistent
v33 ledger copy from the procedure below. The checker opens it read-only
and immutable. Keep this copy isolated from all services. For each completed
original, create a separate private `independent-binding.json` using the
following fields. Acquire the pins directly from their original authorities.

| JSON fields | Exact source |
| --- | --- |
| `request_key` | **Charged stock request key** from the original writer placement. The lane's pre-grant request key can differ. |
| `original_sha256` | START/incarnation digest corroborated by the enrolled owner. |
| `owner_public_key`, `custodian_public_key` | Distinct enrolled **Ed25519 public key bytes**, 64 lowercase hex digits each. TLS fingerprints identify different keys. |
| `policy_generation`, `exclusion_policy_sha256` | Independently retained measured exclusion-policy generation and digest in force for that original. |
| `checkpoint` | Object with numeric `epoch` and hex `checkpoint_sha256` from the original independently journaled terminal custody checkpoint. Use the retained entry for this release even when the host has since advanced. |

From the candidate checkout build the checker once with the reviewed Go
toolchain and a C compiler. Run it for each set of independently enrolled
bindings and archive its exit status and output.

```sh
CGO_ENABLED=1 go build -o "$PRIVATE_TOOLS/checkrelease" ./qualification/guardeddir/checkrelease
"$PRIVATE_TOOLS/checkrelease" "$REVIEW_LEDGER" "$ORIGINAL_CASE/independent-binding.json"
```

The checker reads the release bytes, digest and timestamp and checks the
unique release audit entry. It reuses the native signature verifier on the
owner's retained terminal and on the matching process and storage evidence
at that historical instant. Compare the emitted original, stock request,
release digest, audit sequence and timestamp to the case timeline. The
operator separately authenticates GitHub and stock identities, intake/egress
continuity, physical host effects, the origin of the ledger and independent
pins. A historical receipt check cannot authorize a new release.

### Upgrade, recovery rehearsal and rollback

1. Record pre-upgrade executable and UI manifests, policy/profile and scope
   revisions, writer lineage/generation, live reservations and operation IDs,
   host journals, credential version references and current independent
   anchor heads. Pause new admissions through the operator CLI, stop lane
   polling and fence competing gateways/collectors/queued replays. Let active
   originals settle under the original owners. Account for every pending
   operation and charge, including held capacity. On an old unbound lane,
   complete drain on the original version before attempting the upgrade.
2. With writer shutdown verified, export the **current active v33** using
   the ledger CLI. Keep the original identity file, host-side journals,
   policy, public pins and external fence and custody checkpoints separately
   under their owners. Use a trusted existing private backup root.

   ```sh
   set -eu
   umask 077
   snapdir=$(mktemp -d "$BACKUP_ROOT/guarded-v33.XXXXXXXX")
   capacity-ledger backup --source "$STOPPED_WRITER_DB" --destination "$snapdir/writer.db"
   sha256sum "$snapdir/writer.db"
   capacity-ledger assess-recovery --source "$snapdir/writer.db"
   ```

   Preserve the original digest with the independent reviewer. After verifying
   all writers and replay paths are fenced, rehearse restoration in isolation.
   Use a fresh private destination on the review machine.

   ```sh
   capacity-ledger restore --source "$snapdir/writer.db" --destination "$REVIEW_ROOT/restored.db" --old-writers-fenced
   capacity-ledger assess-recovery --source "$REVIEW_ROOT/restored.db"
   ```

   Run the [disabled comparison](../../docs/disabled-recovery.md) before
   making a rollback decision. Include a separately preserved later archive
   from the original ledger if available. Never reopen a writer to obtain
   one. Missing evidence, divergent histories or an unknown owner require
   a hold and escalation to the independent recovery reviewer.

   Compare global charges and every page of reservations against the backup,
   signed original receipts and later host journals. Use `--after` with
   `next_after` until the last page. Preserve both artifacts offline.
   An unsupported legacy release or missing key requires investigation with
   the original writer and custody owners. Treat exit 3 as uncertain and
   inspect the destination before using a fresh path. Keep the original
   canonical state for upgrade and rollback. If that state is lost, keep
   admission closed and follow the [recovery decision](../../docs/backup-restore.md#loss-of-the-canonical-writer).
3. For a separately supported **offline v32** input, run
   `capacity-ledger backup --source OLD --destination NEW_BACKUP` and
   `capacity-ledger restore --source NEW_BACKUP --destination NEW_RESTORE --old-writers-fenced`
   after independently fencing writers. Use fresh private destinations. Those
   artifacts remain runtime-disabled. `rollback-dir-scaling.sh --offline-v32-ledger`
   accepts the offline input only. Use the active v33 procedure above for the
   fleet writer.
4. Stage the matched binaries/assets, check config, start the original writer
   lineage under pause, then read the same receipt, charge, route and
   generation from the upgraded services. Verify inventory freshness, role
   boundaries and the dashboard on both hosts before authorizing new lanes.
   Capture before/after versions, observed schema, retained history, queued
   work and one approved post-upgrade original. Verify external authority
   journals remain on the same lineage.
5. Exercise rollback by pausing first with the script in §5. Keep original
   guests/owners, receipts and independent journals until exact reconciliation.
   Rehearse the old binary's ability to read its config, schema, indexes and
   journal versions **on the isolated disposable copy**. A rejected downgrade
   is a valid hold and must be recorded as a limitation. Restore old binaries
   and matched UI/config on the same canonical state only after a demonstrated
   compatibility check and accounting for all post-upgrade effects. If
   uncertain, keep admissions paused, preserve the new ledger and anchors,
   and use the compatible forward build to drain. An archive, restore or
   schema version edit cannot be used to resume an older writer.

[Writer migration and fencing](../../docs/tier1-production-writer.md) ·
[SQLite backup and restore](../../docs/backup-restore.md) ·
[Unattended lane configuration](../../docs/unattended-replenishment-916.md)

### Optional managed guardian stock reader

For a fixed pair of prospective lanes on the same approved managed-writer
listener, add exactly two `guardian_stock_readers` entries to the root-only
managed-writer recipe. Each entry contains `client_leaf` (lowercase SHA-256
of the DER certificate), `certificate_file` (protected absolute path to that
public certificate), `pool_id`, `repository_id` (the stock GitHub
repository registration UUID, not the numeric GitHub identifier), and
`provider_name`. Each pool and each repository must be a different one of
the two startup pins; providers must be startup pins and may be shared.
Provision each guardian only its own private TLS key and the existing
managed server/controller pins; never copy the primary writer client key.
Use new independent keys rather than issuing sibling certificates from one
key. Omission preserves existing routes. This pilot role is unavailable
with site assignments, local custody or dynamic scope additions.

A guardian can read its exact pool's identity facts and its own pool's
scoped instance list. The repository is verified from exact stock pool
ownership on both sides of the instance collection. The facade rejects
ambiguous matching-pool rows and exposes no provider identifier values,
job records, pool settings, credential metadata, inspection/control endpoint
or write authority. This uses the existing listener, changes no activation
or admission logic, and is not commissioning or installed evidence.

### Two-host managed demand readers

For on-demand scheduling with the guardian pair, add exactly two
`planner_stock_readers` objects to the managed-writer recipe, each with
`client_leaf` and `certificate_file` as above. Use two new client key
pairs, separate from all other roles. Point each host-local provisioner's
`demand_garm.tls` at its own reader certificate and key, never the
primary writer or guardian key. Keep the managed endpoint, server pin and
both approved GARM repository/provider mappings consistent across hosts.

Both planners must observe the same competition for the single slot.
Unlike a guardian, each can GET only the paired pools, jobs and instance
collections, not individual pools or JIT metadata. Unexpected pool or
instance occupancy blocks planning. No host birth, reservation or allocation
authority is conveyed. Retain each host's own local birth socket and writer
enrollment, and verify actual two-host observations before dispatch.

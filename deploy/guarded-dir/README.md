# Guarded Incus `dir` Scaling Packaging (Default-Off Candidate)

Target platform: **stock GARM v0.2.2**, **stock Incus 7.0.2**, **Debian 13 / Linux 6.12**, **ext4-backed `dir`** on existing disks. No GARM/Incus fork, no disk migration, no modification to production pools. Repository registration and removal stay manual through stock GARM.

All templates in this directory are **strictly default-off** (`enable_custody: false`, `enable_exclusion: false`, `enable_fence: false`, `enable_dir_owner: false`, `enable_intake_broker: false`, `guarded_dir_rollout.mode: "observation_only"`, static systemd units with no `[Install]` section and `Restart=no`). Do not deploy or enable live flags until disposable installed acceptance passes. See [OPERATOR_RUNBOOK.md](OPERATOR_RUNBOOK.md) for the concise operator runbook and [INSTALL_HANDOFF.md](INSTALL_HANDOFF.md) for the exact-head install, preflight, controlled-test-lane qualification, and rollback handoff.

## Declared Privilege Boundary (`debian13-linux612-apparmor-bpf-cgroup-mntns/v1`)

- **Trusted platform**: Linux 6.12 kernel, host PID 1 (`systemd`), and root-administered commissioning (`capacity-dir-custodian`, AppArmor profile loading, `bpffs` device-filter pinning, and separate-device retirement/fence anchors). Unconfined host root outside this declared platform boundary is trusted and explicitly out of scope.
- **Confined / excluded actors**: private `incusd` daemon, container guests, native owner (`capacity-native-domain`), writer (`capacity-tier1-writer`), gateway (`capacity-gateway`), GARM, writer restore tooling, and non-platform host services.
- **Enforcement**:
  1. Pinned deny-default `BPF_PROG_TYPE_CGROUP_DEVICE` filter (`internal/nativedevice/dir_linux.go`) on the private daemon cgroup denying **all block devices** (including major 7 `/dev/loop*`) and `/dev/loop-control` (char 10:237).
  2. Enforcing AppArmor profile (`apparmor/garm-dir-private-daemon.profile.template`) denying `<backing_directory>/`, `<backing_directory>/**` (blocking `O_PATH` traversal), `/dev/loop*`, `/dev/loop-control`, `capability dac_read_search` (blocking `open_by_handle_at`), `capability sys_rawio`, `capability sys_module`, and host mount/umount mutations.
  3. Non-shared private mount namespace (`InaccessiblePaths=<backing_directory>`, private propagation on `<source_directory>`) and exclusive host-side `loop-<index>.lock` bound to boot, allocation digest, and disk sequence.

## Narrow Service Identities (Zero Credential Sharing)

| Service | Linux Identity | mTLS / Key Scope | Forbidden Access |
| --- | --- | --- | --- |
| `capacity-dir-custodian` | `root` (platform boundary) | Storage receipt Ed25519 key + custodian server/anchor TLS | No Incus admin socket, no GARM token, no writer ledger |
| `capacity-dir-fence` | `garm-dir-fence` (dedicated UID/GID) | Separate-device `writeranchor` journal + head store; distinct owner/reader/promoter SPKIs | No Incus socket, no loop devices, no writer SQLite DB |
| `capacity-dir-intake-broker` | confined `root` for local guest corroboration | Intake fence key, separate journal, GitHub and independent egress read credentials | No continuity signing key, Incus admin socket, loop device, backing directory, or writer DB |
| `capacity-native-domain` (dir owner) | `root` confined by systemd + AppArmor + BPF cgroup filter | Owner receipt Ed25519 key + owner TLS | No backing dir, no `/dev/loop*`, no `/dev/loop-control`, no exclusion signing key, no writer DB |
| `capacity-tier1-writer` | `garm-tier1-writer` (dedicated UID/GID) | Sole v33 SQLite ledger + `CreateSigner` Ed25519 key + pinned mTLS roles | No Incus socket, no loop devices, no host root |
| `capacity-gateway` | `garm-gateway` (dedicated UID/GID) | Stateless mTLS client of writer (separate gateway & allocator client certs) | No local writable DB, no Incus socket, no storage keys |
| `capacity-retirement-custodian` | `garm-retirement-custodian` / `root` (separate device) | Separate journal + monotonic head store on distinct `st_dev` | No GARM/Incus credentials |

## Runner Intake-Closure Broker & Uncontrollable Stock Boundaries

Stock GitHub Actions REST APIs and stock GARM v0.2.2 do **not** provide an atomic runner-intake-closure and accepted-work settlement fence: a job-completed event, a `204`/`404` runner deletion response, or missing job events cannot prove zero additional work was dispatched or remains in flight.

- By default (`intake_authority: null`), both `capacity-tier1-writer` and `capacity-native-domain` keep destructive `STOP`/`DELETE` **strictly held** (`enforced_runner_intake_closure` / `ErrUpstreamIntakeContractMissing`).
- `capacity-dir-intake-broker` (`internal/dirintake/broker_linux.go`, `cmd/capacity-dir-intake-broker/`) provides a host-side mediating `AuthorityBackend` over real per-runner Name-Constrained TLS `CONNECT` tunnels for stock `actions/runner` `2.338.2` (`github-actions-jit-v2-v1/2.338.2`; official `linux-x64` SHA-256 `baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40`). Unknown or older runner versions remain held (`unapproved_runner_release`), and `preflight` checks read-only GitHub registration eligibility (`/actions/runners/downloads` version + checksum) and runtime eligibility (active pinned workflows + runner inventory). Unrecognized control-plane paths/methods and non-control-plane hosts are denied by default (`403`). It serializes intake calls (`POST /session`, `GET /message`, `POST /acknowledge`, `POST /acquirejob`) with durable pre-forward `in_flight` state, enforces pinned `runnerVersion=2.338.2` on the wire, seals intake before certifying settlement (durably accounting for any racing assignment), requires exact completion identity with zero single-assignment fallback and verified durable disk commits, corroborates with direct authenticated GitHub completion plus guest `protectedinit` terminal state, advances an independent `writeranchor.Store`, recovers lost ACKs by exact readback, and fails closed on persistence errors, lost upstream replies, or crashes.
- **No-direct-path policy & guest trust**: `protectedboot.ControlPlaneMediation` + `protectedinit.Boot()` pin the guest listener's `HTTPS_PROXY`, `SSL_CERT_FILE=/etc/garm-capacity/broker-control-plane-ca.pem` (critical X.509 Name Constraints restricted to `actions.githubusercontent.com`), and `SSL_CERT_DIR=/nonexistent` (zero system TLS store modification). The nftables template restricts the configured interface and the broker preflight reports a point-in-time read. Installed START and new release require separately commissioned continuous enforcement for the exact original. [Independent egress gate](INSTALL_HANDOFF.md#independent-egress-continuity-gate)
- **Controlled test lane vs arbitrary shared-CI release**:
  - `controlled_test_lane` pins explicit numeric test `allowed_workflow_ids` for disposable qualification only.
  - `shared_ci_arbitrary_workflows` is hard-held (`arbitrary_workflows_require_listener_worker_credential_isolation`) because stock `actions/runner` runs `Runner.Listener` and workflow steps under the same UID (`1001`) with access to `.credentials_rsaparams`. An egress allowlist is **not** credential isolation. Solving arbitrary workflows requires listener/worker credential separation in `actions/runner` (separate UIDs, listener RSA key inaccessible to job steps) and/or an atomic server-side GitHub intake-closure API.

## Read-Only Preflight

Run these read-only checks before commissioning any write-capable test on disposable hosts:

```sh
capacity-native-domain --check-dir-acceptance /etc/garm-dir/acceptance-host-a.json
capacity-native-domain --check-dir-owner-config --dir-owner-config /etc/garm-dir/dir-owner-host-a.json
capacity-dir-custodian preflight /etc/garm-dir/dir-custodian-host-a.json
capacity-dir-fence preflight /etc/garm-dir/dir-fence-host-a.json
capacity-dir-intake-broker preflight /etc/garm-dir/dir-intake-broker-host-a.json
```

## Operator Rollback

Run `./rollback-dir-scaling.sh --operator-config /etc/garm-dir/writer-operator.json --output-dir /var/backups/garm-dir-rollback` to:

1. Immediately pause new grants/placements (`capacity-tier1-writer pause`).
2. Capture current writer status, charges, and held originals (`capacity-tier1-writer status`).
3. Leave occupied/ambiguous charges, running guests, and all journals untouched.
4. Use `capacity-ledger backup` for supported v32 and active v33 ledgers. Follow [upgrade and rollback](OPERATOR_RUNBOOK.md#upgrade-recovery-rehearsal-and-rollback) for the fenced rehearsal and read-only charge assessment.

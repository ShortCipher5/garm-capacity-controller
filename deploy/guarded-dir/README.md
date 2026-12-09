# Guarded Incus `dir` Scaling Packaging (Default-Off Candidate)

Target platform: **stock GARM v0.2.2**, **stock Incus 7.0.2**, **Debian 13 / Linux 6.12**, **ext4-backed `dir`** on existing disks. No GARM/Incus fork, no disk migration, no modification to production pools. Repository registration and removal stay manual through stock GARM.

All templates in this directory are **strictly default-off** (`enable_custody: false`, `enable_fence: false`, `enable_dir_owner: false`, `enable_broker: false`, static systemd units with no `[Install]` section and `Restart=no`). Do not deploy or enable live flags until disposable installed acceptance passes.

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
| `capacity-dir-intake-broker` | `garm-dir-intake-broker` (dedicated UID/GID) | Intake fence Ed25519 key + separate `writeranchor` store + pinned owner/reader mTLS + GitHub read-only token | No Incus admin socket, no loop devices, no backing directory, no writer DB, no GARM admin token |
| `capacity-native-domain` (dir owner) | `root` confined by systemd + AppArmor + BPF cgroup filter | Owner receipt Ed25519 key + owner TLS | No backing dir, no `/dev/loop*`, no `/dev/loop-control`, no exclusion signing key, no writer DB |
| `capacity-tier1-writer` | `garm-tier1-writer` (dedicated UID/GID) | Sole v33 SQLite ledger + `CreateSigner` Ed25519 key + pinned mTLS roles | No Incus socket, no loop devices, no host root |
| `capacity-gateway` | `garm-gateway` (dedicated UID/GID) | Stateless mTLS client of writer (separate gateway & allocator client certs) | No local writable DB, no Incus socket, no storage keys |
| `capacity-retirement-custodian` | `garm-retirement-custodian` / `root` (separate device) | Separate journal + monotonic head store on distinct `st_dev` | No GARM/Incus credentials |

## Runner Intake-Closure Broker & Uncontrollable Stock Boundaries

Stock GitHub Actions REST APIs and stock GARM v0.2.2 do **not** provide an atomic runner-intake-closure and accepted-work settlement fence: a job-completed event, a `204`/`404` runner deletion response, or missing job events cannot prove zero additional work was dispatched or remains in flight.

- By default (`intake_authority: null`), both `capacity-tier1-writer` and `capacity-native-domain` keep destructive `STOP`/`DELETE` **strictly held** (`enforced_runner_intake_closure` / `ErrUpstreamIntakeContractMissing`).
- `capacity-dir-intake-broker` (`internal/dirintake/broker_linux.go`, `cmd/capacity-dir-intake-broker/`) provides a host-side mediating `AuthorityBackend` for stock `actions/runner` V2 (`GET /message`, `POST /acquirejob`, `POST /completejob`) and V1 (`GET /_apis/distributedtask/pools/.../messages`) traffic. It serializes intake calls with durable pre-forward `in_flight` state, seals intake before certifying settlement (including any concurrent in-flight assignment and rejecting post-seal polls with `403`), corroborates with direct authenticated GitHub completion verification plus guest `protectedinit` terminal state, advances an independent `writeranchor.Store`, recovers lost ACKs by exact readback, and locks permanently to `ambiguous_held` on lost upstream replies or mid-call crashes.
- **Residual uncontrollable boundaries on stock GitHub Actions / stock `actions/runner`** (detailed in `cmd/capacity-dir-intake-broker/README.md` and `docs/guarded-dir-scaling.md`):
  1. Requires exclusive mediated guest egress (host firewall blocking direct guest TCP 443 to GitHub + reviewed guest image/egress proxy routing; `internal/protectedinit/boot_linux.go` currently launches the runner with a minimal env without `HTTPS_PROXY`, requiring reviewed guest egress/proxy commissioning).
  2. Stock `actions/runner` runs `Runner.Listener` and workflow jobs under the same UID (`1001`), so untrusted workflow steps can read `.credentials_rsaparams` unless strict guest egress allowlisting blocks off-host exfiltration.
  3. GitHub's internal `broker.actions.githubusercontent.com` / `acquirejob` wire format is unversioned/proprietary (unknown non-empty payloads fail closed to `ambiguous_held`).
  4. The smallest upstream contract removing all TLS-mediation and off-host credential boundaries is an atomic GitHub Actions REST API `POST /repos/{owner}/{repo}/actions/runners/{runner_id}/close-intake` returning a monotonic fence receipt and complete dispatched/settled job list.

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
4. Optionally export offline v32 ledger snapshots only via `capacity-ledger backup` (never copy a raw live WAL `.db` file alone).

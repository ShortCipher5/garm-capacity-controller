# Guarded Incus `dir` Disposable Installed Acceptance

Entry point for CJ to qualify guarded shared autoscaling on **two distinct disposable logical hosts** (`host_a`, `host_b`) and **two private test repositories** (`repo_a`, `repo_b`) with **shared cap 1** and **warm idle 0**.

## Evidence Separation

| Evidence Class | Source | What It Proves |
| --- | --- | --- |
| `mock_unit_test` | `qualification/guardeddir/test_acceptance.py` | Acceptance driver validation & fail-closed gating only |
| `local_go_race_test` | `go test -race` (`internal/dircustody`, `internal/dirfence`, `internal/dirintake`, `internal/tier1writer`, `cmd/capacity-*`) | In-process/loopback mTLS protocol, rollback resistance, intake conflict, platform parsers, and atomic release invariants |
| `disposable_installed_preflight` | `run_acceptance.py --mode preflight` on Debian 13 / Linux 6.12 / Incus 7.0.2 / GARM v0.2.2 | Read-only live host verification of ext4/loop mounts, AppArmor + BPF cgroup confinement, independent fence, custodian, and writer status |
| `disposable_installed_turnover` | `run_acceptance.py --mode turnover --allow-disposable-installed-write` on commissioned disposable hosts | Real two-repo cap-1 turnover and failure-injection matrix on real hardware/VMs |

## Prerequisites (CJ Owned)

1. Provision two disposable Debian 13 / Linux 6.12 hosts with stock Incus 7.0.2 and local ext4 filesystems, plus stock GARM v0.2.2.
2. Manually register both private test repositories and their dedicated test pools through stock GARM v0.2.2 (keep repo registration and removal manual).
3. Commission the host platform boundary (`deploy/guarded-dir/`): AppArmor profile in `enforce` mode, pinned `BPF_PROG_TYPE_CGROUP_DEVICE` filter via `nativedevice.InstallDirDaemonFilter`, independent `capacity-dir-fence` (separate device/restore domain), independent `capacity-retirement-custodian`, and `capacity-dir-custodian`.
4. **Upstream intake-closure gate**: Because stock GitHub Actions REST APIs and stock GARM v0.2.2 cannot supply an atomic runner-intake-closure + accepted-work settlement fence, `enforced_runner_intake_closure` remains held unless an independently commissioned intake-closure authority (`internal/dirintake`) is configured.

## Running Preflight (Default, Read-Only)

```sh
python3 qualification/guardeddir/run_acceptance.py --manifest /etc/garm-dir/acceptance-manifest.json
```

## Running Disposable Turnover (Explicit Opt-In)

```sh
python3 qualification/guardeddir/run_acceptance.py \
  --manifest /etc/garm-dir/acceptance-manifest.json \
  --mode turnover \
  --scenario happy_two_repo_cap_one \
  --allow-disposable-installed-write \
  --output /var/lib/garm-dir-acceptance/report.json
```

Supported `--scenario` values:
`happy_two_repo_cap_one`, `lost_ack`, `restart_restore`, `stale_witness`, `delayed_assignment`, `revoked_authority`, `competing_storage`, `same_name_replacement`, `headroom_pressure`, `replay_foreign`.

## Operator Rollback

Use `deploy/guarded-dir/rollback-dir-scaling.sh` to pause new placements first without erasing charges or journals.

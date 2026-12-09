#!/usr/bin/env python3
"""Disposable installed acceptance entry point for guarded Incus dir scaling (#907).

Runs against two distinct disposable logical hosts (host A, host B) and two
private test repositories (repo A, repo B) sharing a single group capped at 1.
Repository registration and removal remain manual through stock GARM v0.2.2.

Default mode is strictly read-only (`--mode preflight`). Write-capable turnover
requires `--mode turnover --allow-disposable-installed-write` AND zero
preflight hold reasons on both hosts.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import os
import pathlib
import subprocess
import sys
from typing import Any, Callable


EVIDENCE_PREFLIGHT = "disposable_installed_preflight"
EVIDENCE_TURNOVER = "disposable_installed_turnover"

FAILURE_SCENARIOS = (
    "happy_two_repo_cap_one",
    "lost_ack",
    "restart_restore",
    "stale_witness",
    "delayed_assignment",
    "revoked_authority",
    "competing_storage",
    "same_name_replacement",
    "headroom_pressure",
    "replay_foreign",
)


@dataclasses.dataclass(frozen=True)
class HostSpec:
    name: str
    repository_id: str
    pool_id: str
    acceptance_record: str
    owner_config: str
    custodian_config: str
    fence_config: str
    ssh_prefix: tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class AcceptanceManifest:
    group_id: str
    shared_runner_cap: int
    warm_idle: int
    writer_operator_config: str
    host_a: HostSpec
    host_b: HostSpec
    native_domain_bin: str = "capacity-native-domain"
    custodian_bin: str = "capacity-dir-custodian"
    fence_bin: str = "capacity-dir-fence"
    writer_bin: str = "capacity-tier1-writer"


def load_manifest(path: str) -> AcceptanceManifest:
    raw = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("manifest must be a JSON object")
    if raw.get("shared_runner_cap") != 1 or raw.get("warm_idle") != 0:
        raise ValueError("acceptance requires shared_runner_cap == 1 and warm_idle == 0")

    def parse_host(key: str) -> HostSpec:
        h = raw.get(key)
        if not isinstance(h, dict):
            raise ValueError(f"missing {key}")
        for field in ("name", "repository_id", "pool_id", "acceptance_record", "owner_config", "custodian_config", "fence_config"):
            if not isinstance(h.get(field), str) or not h[field].strip():
                raise ValueError(f"{key}.{field} must be a non-empty string")
        prefix = tuple(h.get("ssh_prefix", []))
        return HostSpec(
            name=h["name"],
            repository_id=h["repository_id"],
            pool_id=h["pool_id"],
            acceptance_record=h["acceptance_record"],
            owner_config=h["owner_config"],
            custodian_config=h["custodian_config"],
            fence_config=h["fence_config"],
            ssh_prefix=prefix,
        )

    host_a = parse_host("host_a")
    host_b = parse_host("host_b")
    if host_a.name == host_b.name:
        raise ValueError("host_a and host_b must be two distinct logical hosts")
    if host_a.repository_id == host_b.repository_id:
        raise ValueError("host_a and host_b must target two distinct test repositories")
    if host_a.pool_id == host_b.pool_id:
        raise ValueError("host_a and host_b must use distinct GARM pools")

    writer_cfg = raw.get("writer_operator_config")
    if not isinstance(writer_cfg, str) or not writer_cfg.strip():
        raise ValueError("writer_operator_config must be set")

    return AcceptanceManifest(
        group_id=str(raw.get("group_id", "")),
        shared_runner_cap=1,
        warm_idle=0,
        writer_operator_config=writer_cfg,
        host_a=host_a,
        host_b=host_b,
        native_domain_bin=str(raw.get("native_domain_bin", "capacity-native-domain")),
        custodian_bin=str(raw.get("custodian_bin", "capacity-dir-custodian")),
        fence_bin=str(raw.get("fence_bin", "capacity-dir-fence")),
        writer_bin=str(raw.get("writer_bin", "capacity-tier1-writer")),
    )


Runner = Callable[[list[str]], tuple[int, str, str]]


def default_runner(argv: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=30)
    return proc.returncode, proc.stdout, proc.stderr


def run_json_command(runner: Runner, argv: list[str]) -> tuple[bool, dict[str, Any], str]:
    rc, out, err = runner(argv)
    if rc != 0:
        return False, {}, (err.strip() or out.strip() or f"exit {rc}")
    try:
        parsed = json.loads(out)
    except json.JSONDecodeError as exc:
        return False, {}, f"invalid JSON output: {exc}"
    if not isinstance(parsed, dict):
        return False, {}, "expected JSON object output"
    return True, parsed, ""


def preflight_host(manifest: AcceptanceManifest, host: HostSpec, runner: Runner) -> dict[str, Any]:
    holds: list[str] = []
    checks: dict[str, Any] = {}

    def invoke(cmd: list[str]) -> tuple[bool, dict[str, Any], str]:
        return run_json_command(runner, list(host.ssh_prefix) + cmd)

    # 1. Read-only dir acceptance record check
    ok, data, err = invoke([manifest.native_domain_bin, "--check-dir-acceptance", host.acceptance_record])
    checks["dir_acceptance"] = {"ok": ok, "data": data, "error": err}
    if not ok:
        holds.append(f"{host.name}:dir_acceptance_failed")

    # 2. Read-only dir owner preflight (includes platform boundary + intake authority status)
    ok, data, err = invoke([manifest.native_domain_bin, "--check-dir-owner-config", "--dir-owner-config", host.owner_config])
    checks["dir_owner"] = {"ok": ok, "data": data, "error": err}
    if not ok:
        holds.append(f"{host.name}:dir_owner_preflight_failed")
    else:
        for reason in data.get("hold_reasons") or []:
            holds.append(f"{host.name}:owner:{reason}")

    # 3. Read-only dir custodian preflight
    ok, data, err = invoke([manifest.custodian_bin, "preflight", host.custodian_config])
    checks["dir_custodian"] = {"ok": ok, "data": data, "error": err}
    if not ok:
        holds.append(f"{host.name}:dir_custodian_preflight_failed")
    else:
        for reason in data.get("hold_reasons") or []:
            holds.append(f"{host.name}:custodian:{reason}")

    # 4. Read-only independent generation fence preflight
    ok, data, err = invoke([manifest.fence_bin, "preflight", host.fence_config])
    checks["dir_fence"] = {"ok": ok, "data": data, "error": err}
    if not ok:
        holds.append(f"{host.name}:dir_fence_preflight_failed")
    else:
        for reason in data.get("hold_reasons") or []:
            holds.append(f"{host.name}:fence:{reason}")

    return {
        "host": host.name,
        "repository_id": host.repository_id,
        "pool_id": host.pool_id,
        "ready": len(holds) == 0,
        "hold_reasons": holds,
        "checks": checks,
    }


def run_preflight(manifest: AcceptanceManifest, runner: Runner) -> dict[str, Any]:
    hosts = [
        preflight_host(manifest, manifest.host_a, runner),
        preflight_host(manifest, manifest.host_b, runner),
    ]
    holds: list[str] = []
    for h in hosts:
        holds.extend(h["hold_reasons"])

    ok, writer_status, err = run_json_command(
        runner, [manifest.writer_bin, "status", "--config", manifest.writer_operator_config]
    )
    if not ok:
        holds.append("writer:status_unavailable")
    else:
        if not writer_status.get("activated"):
            holds.append("writer:not_activated")
        if writer_status.get("fenced"):
            holds.append("writer:authority_fenced")
        if not writer_status.get("retirement_custody_ready"):
            holds.append("writer:retirement_custody_not_ready")

    return {
        "evidence_class": EVIDENCE_PREFLIGHT,
        "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "topology": {
            "group_id": manifest.group_id,
            "shared_runner_cap": manifest.shared_runner_cap,
            "warm_idle": manifest.warm_idle,
            "hosts": [manifest.host_a.name, manifest.host_b.name],
            "repositories": [manifest.host_a.repository_id, manifest.host_b.repository_id],
        },
        "writer_status": {"ok": ok, "data": writer_status, "error": err},
        "hosts": hosts,
        "ready_for_disposable_turnover": len(holds) == 0,
        "hold_reasons": holds,
    }


def verify_turnover_gate(
    manifest: AcceptanceManifest,
    allow_write: bool,
    scenario: str,
    runner: Runner,
) -> tuple[int, dict[str, Any]]:
    if scenario not in FAILURE_SCENARIOS:
        raise ValueError(f"unsupported scenario: {scenario}")
    preflight = run_preflight(manifest, runner)
    report: dict[str, Any] = {
        "evidence_class": EVIDENCE_TURNOVER,
        "scenario": scenario,
        "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "preflight": preflight,
        "executed": False,
        "hold_reasons": list(preflight["hold_reasons"]),
    }
    if not allow_write:
        report["hold_reasons"].append("explicit_write_opt_in_required")
        return 2, report
    if not preflight["ready_for_disposable_turnover"]:
        return 3, report

    # All independent preflights and custody/fence/intake gates are verified.
    # Capture initial writer status before manual stock GARM job dispatch.
    ok, before_status, err = run_json_command(
        runner, [manifest.writer_bin, "status", "--config", manifest.writer_operator_config]
    )
    if not ok:
        report["hold_reasons"].append(f"writer_status_failed:{err}")
        return 3, report
    report["before_writer_status"] = before_status
    report["executed"] = True
    report["next_manual_steps"] = [
        "Confirm both test repositories are manually registered in stock GARM v0.2.2 with cap 1 and warm idle 0.",
        f"Trigger deterministic test workflow on repo A ({manifest.host_a.repository_id}) and repo B ({manifest.host_b.repository_id}).",
        "Verify A acquires the sole slot, B waits, A settles and retires original process+storage, exactly one release commits, and B starts.",
        f"Apply scenario check '{scenario}' and re-capture `capacity-tier1-writer status` to verify zero unauthorized physical writes and zero double release.",
    ]
    return 0, report


def main(argv: list[str] | None = None, runner: Runner = default_runner) -> int:
    parser = argparse.ArgumentParser(description="Guarded Incus dir disposable installed acceptance entry point")
    parser.add_argument("--manifest", required=True, help="Path to two-host, two-repo cap-1 acceptance manifest JSON")
    parser.add_argument("--mode", choices=("preflight", "turnover"), default="preflight")
    parser.add_argument("--scenario", choices=FAILURE_SCENARIOS, default="happy_two_repo_cap_one")
    parser.add_argument(
        "--allow-disposable-installed-write",
        action="store_true",
        help="Explicit opt-in required for turnover mode on disposable test hosts only",
    )
    parser.add_argument("--output", help="Optional path to write canonical JSON evidence report")
    args = parser.parse_args(argv)

    manifest = load_manifest(args.manifest)
    if args.mode == "preflight":
        report = run_preflight(manifest, runner)
        rc = 0 if report["ready_for_disposable_turnover"] else 1
    else:
        rc, report = verify_turnover_gate(manifest, args.allow_disposable_installed_write, args.scenario, runner)

    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        pathlib.Path(args.output).write_text(encoded, encoding="utf-8")
    sys.stdout.write(encoded)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())

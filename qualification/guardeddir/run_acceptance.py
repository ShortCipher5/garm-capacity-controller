#!/usr/bin/env python3
"""Disposable installed acceptance entry point for guarded Incus dir scaling (#907).

Runs against two distinct disposable logical hosts (host A, host B) and two
private test repositories (repo A, repo B) sharing a single group capped at 1
with warm idle 0. Repository registration and removal remain manual through
stock GARM v0.2.2.

Modes:
  - `--mode preflight` (default, read-only):
      Checks host acceptance records, dir owner preflight, dir custodian
      preflight, independent generation fence preflight, REQUIRED host
      onboarding checks, REQUIRED independent storage exclusion authority
      preflights, optional dir intake broker preflight, and writer status.
      Emits a READINESS record (`evidence_class: "disposable_installed_readiness"`)
      with `result` set to `"ready"` or `"held"`. A preflight-only record
      ALWAYS sets `executed: false` and `passed: false`; readiness alone never
      counts as installed turnover. An observation-only exclusion authority
      never reports `ready_for_exclusion_authority` and can never qualify a
      host for the controlled live lane.
  - `--mode init-outcome-template`:
      Writes an unfilled observed-outcome template bound to the manifest
      topology. The template is guaranteed to fail `verify-outcome` until an
      operator fills it with verified runtime evidence from a real disposable
      installed run.
  - `--mode verify-outcome --evidence <path>`:
      Strictly verifies an observed installed outcome record
      (`evidence_class: "disposable_installed_observed"`). Rejects mock,
      local-test, readiness-only, unfilled, unsupported, stale, partial,
      out-of-order, or mismatched evidence. Requires two distinct logical hosts,
      two test repos, one shared slot (A starts and owns the charge -> B waits
      -> A's actual intake and work settle -> A's original process and storage
      retire -> exactly one release commits -> B starts afterward), plus
      observed `lost_ack` and `restart_restore` failure-injection proof.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import os
import re
import subprocess
import sys
from typing import Any, Callable


EVIDENCE_READINESS = "disposable_installed_readiness"
EVIDENCE_OBSERVED = "disposable_installed_observed"
EVIDENCE_VERIFICATION = "disposable_installed_outcome_verification"

REQUIRED_INTAKE_FENCE_VERSION = "garm-native-dir-intake-fence/v1"
REQUIRED_CONTINUITY_VERSION = "garm-dir-egress-continuity/v2"
REQUIRED_CONTINUITY_MECHANISM = "exclusive-private-egress/v1"
REQUIRED_WORKFLOW_LANE = "controlled_test_lane"
PINNED_RUNNER_RELEASE = "2.338.2"
REQUIRED_PROTOCOL_PROFILE_PREFIX = "github-actions-jit-v2-v1/"
PINNED_PROTOCOL_PROFILE = REQUIRED_PROTOCOL_PROFILE_PREFIX + PINNED_RUNNER_RELEASE
# These must equal the signed nativeidentity.DirStorageRetirement receipt
# result constants produced by the installed custodian; readiness or outcome
# evidence recording any other string (including a plain DELETE ack, a bare
# unlink, or the retired pre-proof wording) can never qualify installed live
# scaling.
STORAGE_RETIREMENT_LOOP_RESULT = "original_loop_removed_unbound_zero_openers"
STORAGE_RETIREMENT_BACKING_RESULT = "original_single_link_removed_and_closed"
STORAGE_RETIREMENT_REFERENCES_RESULT = "no_surviving_handle_reference_observed"
REQUIRED_EXCLUSION_STATUS = "ready_for_exclusion_authority"
APPROVED_RUNNER_ARCHIVES = {
    "x64": "baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40",
    "arm64": "670adb2f268fe21dcbb58b3db0e0aa9d5b3bddfe2c651481336e561ff86de945",
}
REQUIRED_BINARIES = (
    "capacity-native-domain",
    "capacity-dir-custodian",
    "capacity-dir-fence",
    "capacity-dir-intake-broker",
    "capacity-tier1-writer",
    "capacity-protected-boot",
)

REQUIRED_FAILURE_SCENARIOS = (
    "lost_ack",
    "restart_restore",
)

OPTIONAL_FAILURE_SCENARIOS = (
    "stale_witness",
    "delayed_assignment",
    "revoked_authority",
    "competing_storage",
    "same_name_replacement",
    "headroom_pressure",
    "replay_foreign",
)

ALL_FAILURE_SCENARIOS = REQUIRED_FAILURE_SCENARIOS + OPTIONAL_FAILURE_SCENARIOS

DEFAULT_MAX_READINESS_AGE_SECONDS = 86400
MAX_INTAKE_FENCE_LIFETIME_SECONDS = 10
MAX_FUTURE_SKEW_SECONDS = 5

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


@dataclasses.dataclass(frozen=True)
class HostSpec:
    name: str
    repository_id: str
    pool_id: str
    acceptance_record: str
    owner_config: str
    custodian_config: str
    fence_config: str
    intake_broker_config: str = ""
    onboarding_config: str = ""
    exclusion_config: str = ""
    ssh_prefix: tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class HostReceipts:
    allocation_sha256: str
    original_sha256: str
    request_key: str
    release_receipt_sha256: str = ""
    released_original_sha256: str = ""
    released_request_key: str = ""
    storage_terminal_record_sha256: str = ""
    custodian_checkpoint_sha256: str = ""
    storage_delete_claim: str = ""
    storage_delete_operation: str = ""


@dataclasses.dataclass(frozen=True)
class AcceptanceManifest:
    group_id: str
    shared_runner_cap: int
    warm_idle: int
    writer_operator_config: str
    host_a: HostSpec
    host_b: HostSpec
    expected_revision: str
    binary_digests: dict[str, str]
    native_domain_bin: str = "capacity-native-domain"
    custodian_bin: str = "capacity-dir-custodian"
    fence_bin: str = "capacity-dir-fence"
    intake_broker_bin: str = "capacity-dir-intake-broker"
    writer_bin: str = "capacity-tier1-writer"
    onboard_bin: str = "capacity-dir-onboard"
    exclusion_bin: str = "capacity-dir-exclusion-authority"


def decode_record(raw: str) -> dict[str, Any]:
    def unique(pairs):
        record = {}
        for key, value in pairs:
            if key in record:
                raise ValueError("duplicate evidence field")
            record[key] = value
        return record

    def reject_constant(_):
        raise ValueError("invalid numeric constant")

    record = json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)
    if not isinstance(record, dict):
        raise ValueError("expected JSON object")
    return record


def read_record(path: str) -> dict[str, Any]:
    with open(path, "rb") as source:
        raw = source.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("evidence exceeds four MiB")
    return decode_record(raw.decode("utf-8"))


def load_manifest(path: str) -> AcceptanceManifest:
    raw = read_record(path)
    if not _eq_int(raw, "shared_runner_cap", 1) or not _eq_int(raw, "warm_idle", 0):
        raise ValueError("acceptance requires shared_runner_cap == 1 and warm_idle == 0")
    group_id = raw.get("group_id")
    if not isinstance(group_id, str) or not group_id.strip():
        raise ValueError("group_id must be a non-empty string")

    def parse_host(key: str) -> HostSpec:
        h = raw.get(key)
        if not isinstance(h, dict):
            raise ValueError(f"missing {key}")
        for field in (
            "name",
            "repository_id",
            "pool_id",
            "acceptance_record",
            "owner_config",
            "custodian_config",
            "fence_config",
            "onboarding_config",
            "exclusion_config",
        ):
            if not isinstance(h.get(field), str) or not h[field].strip():
                raise ValueError(f"{key}.{field} must be a non-empty string")
        intake_cfg = h.get("intake_broker_config", "")
        if intake_cfg is None:
            intake_cfg = ""
        if not isinstance(intake_cfg, str):
            raise ValueError(f"{key}.intake_broker_config must be a string")
        prefix_raw = h.get("ssh_prefix", [])
        if not isinstance(prefix_raw, list) or any(not isinstance(x, str) for x in prefix_raw):
            raise ValueError(f"{key}.ssh_prefix must be a list of strings")
        return HostSpec(
            name=h["name"].strip(),
            repository_id=h["repository_id"].strip(),
            pool_id=h["pool_id"].strip(),
            acceptance_record=h["acceptance_record"].strip(),
            owner_config=h["owner_config"].strip(),
            custodian_config=h["custodian_config"].strip(),
            fence_config=h["fence_config"].strip(),
            intake_broker_config=intake_cfg.strip(),
            onboarding_config=h["onboarding_config"].strip(),
            exclusion_config=h["exclusion_config"].strip(),
            ssh_prefix=tuple(prefix_raw),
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

    expected_revision = raw.get("expected_revision")
    if not _is_hex40(expected_revision):
        raise ValueError("expected_revision must be the reviewed 40-char lowercase hex git commit SHA")

    binary_digests = raw.get("binary_digests")
    if not isinstance(binary_digests, dict) or set(binary_digests.keys()) != set(REQUIRED_BINARIES):
        raise ValueError("binary_digests must map exactly the required installed binaries")
    for bname, digest in binary_digests.items():
        if not _is_hex64(digest):
            raise ValueError(f"binary_digests.{bname} must be a 64-char lowercase hex sha256")

    return AcceptanceManifest(
        group_id=group_id.strip(),
        shared_runner_cap=1,
        warm_idle=0,
        writer_operator_config=writer_cfg.strip(),
        host_a=host_a,
        host_b=host_b,
        expected_revision=expected_revision,
        binary_digests={name: digest for name, digest in binary_digests.items()},
        native_domain_bin=str(raw.get("native_domain_bin", "capacity-native-domain")),
        custodian_bin=str(raw.get("custodian_bin", "capacity-dir-custodian")),
        fence_bin=str(raw.get("fence_bin", "capacity-dir-fence")),
        intake_broker_bin=str(raw.get("intake_broker_bin", "capacity-dir-intake-broker")),
        writer_bin=str(raw.get("writer_bin", "capacity-tier1-writer")),
        onboard_bin=str(raw.get("onboard_bin", "capacity-dir-onboard")),
        exclusion_bin=str(raw.get("exclusion_bin", "capacity-dir-exclusion-authority")),
    )


def manifest_topology(manifest: AcceptanceManifest) -> dict[str, Any]:
    return {
        "group_id": manifest.group_id,
        "shared_runner_cap": manifest.shared_runner_cap,
        "warm_idle": manifest.warm_idle,
        "host_a": {
            "name": manifest.host_a.name,
            "repository_id": manifest.host_a.repository_id,
            "pool_id": manifest.host_a.pool_id,
        },
        "host_b": {
            "name": manifest.host_b.name,
            "repository_id": manifest.host_b.repository_id,
            "pool_id": manifest.host_b.pool_id,
        },
    }


Runner = Callable[[list[str]], tuple[int, str, str]]


def default_runner(argv: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=30)
    return proc.returncode, proc.stdout, proc.stderr


def run_json_command(runner: Runner, argv: list[str]) -> tuple[bool, dict[str, Any], str]:
    try:
        rc, out, _ = runner(argv)
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return False, {}, "probe unavailable or timed out"
    if rc != 0:
        return False, {}, f"probe failed with exit {rc}"
    try:
        parsed = decode_record(out)
    except (ValueError, RecursionError):
        return False, {}, "invalid probe JSON"
    return True, parsed, ""


def _owner_egress_ready(owner: Any) -> bool:
    egress = owner.get("egress") if isinstance(owner, dict) else None
    return (
        isinstance(egress, dict)
        and egress.get("exclusive_path_ready") is True
        and egress.get("transport") == "paused_private_capsule"
        and egress.get("namespace_handoff") == "guardian_owned_listener"
    )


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

    # 2. Read-only dir owner preflight (includes platform boundary + intake authority status + runner release pin)
    ok, data, err = invoke([manifest.native_domain_bin, "--check-dir-owner-config", "--dir-owner-config", host.owner_config])
    checks["dir_owner"] = {"ok": ok, "data": data, "error": err}
    if not ok:
        holds.append(f"{host.name}:dir_owner_preflight_failed")
    else:
        for reason in data.get("hold_reasons") or []:
            holds.append(f"{host.name}:owner:{reason}")
        if data.get("runner_release") != PINNED_RUNNER_RELEASE:
            holds.append(f"{host.name}:owner:unapproved_runner_release")
        if not _owner_egress_ready(data):
            hold = f"{host.name}:owner:independent_egress_attachment_unavailable"
            if hold not in holds:
                holds.append(hold)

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

    # 5. Read-only dir intake broker configuration readiness
    if host.intake_broker_config:
        ok, data, err = invoke([manifest.intake_broker_bin, "preflight", host.intake_broker_config])
        checks["dir_intake_broker"] = {"ok": ok, "data": data, "error": err}
        if not ok:
            holds.append(f"{host.name}:dir_intake_broker_preflight_failed")
        else:
            for reason in data.get("hold_reasons") or []:
                holds.append(f"{host.name}:intake_broker:{reason}")
            if data.get("mediation_ca_verified") is not True:
                holds.append(f"{host.name}:intake_broker:mediation_ca_unproven")
            if data.get("workflow_lane") != REQUIRED_WORKFLOW_LANE:
                holds.append(f"{host.name}:intake_broker:workflow_lane_not_controlled_test")
            if data.get("runner_release") != PINNED_RUNNER_RELEASE or data.get("protocol_profile") != PINNED_PROTOCOL_PROFILE:
                holds.append(f"{host.name}:intake_broker:unapproved_runner_release")
            if data.get("registration_eligible") is not True:
                holds.append(f"{host.name}:intake_broker:registration_eligibility_unverified")
            if data.get("runtime_eligible") is not True:
                holds.append(f"{host.name}:intake_broker:runtime_eligibility_unverified")
            if data.get("inventory_complete") is not True:
                holds.append(f"{host.name}:intake_broker:github_runners_inventory_incomplete")
            if data.get("continuity_required") is not True or data.get("continuity_authority_configured") is not True:
                holds.append(f"{host.name}:intake_broker:independent_egress_continuity_authority_unconfigured")
            if data.get("live_assignment_certified") is True:
                holds.append(f"{host.name}:intake_broker:preflight_cannot_certify_live_assignment")
    else:
        holds.append(f"{host.name}:intake_broker_config_missing")

    # 6. REQUIRED host onboarding & coexistence eligibility check. A missing
    # config fails at manifest load; a failed, skipped, or ineligible result
    # holds the host here and in outcome verification.
    if not host.onboarding_config:
        holds.append(f"{host.name}:host_onboarding_config_missing")
    else:
        ok, data, err = invoke([manifest.onboard_bin, "check", host.onboarding_config])
        checks["host_onboarding"] = {"ok": ok, "data": data, "error": err}
        if not ok:
            holds.append(f"{host.name}:host_onboarding_check_failed")
        else:
            if data.get("eligible_for_shared_scaling") is not True:
                holds.append(f"{host.name}:onboarding:host_ineligible_for_shared_scaling")
            if isinstance(data.get("host"), str) and data["host"] and data["host"] != host.name:
                holds.append(f"{host.name}:onboarding:wrong_host_evidence")
            for item in data.get("missing_items") or []:
                holds.append(f"{host.name}:onboarding:{item}")

    # 7. REQUIRED independent storage exclusion authority preflight. An
    # observation-only or uncommissioned authority never reports
    # ready_for_exclusion_authority, so it can never qualify a host for the
    # controlled live lane.
    if not host.exclusion_config:
        holds.append(f"{host.name}:dir_exclusion_authority_config_missing")
    else:
        ok, data, err = invoke([manifest.exclusion_bin, "preflight", host.exclusion_config])
        checks["dir_exclusion_authority"] = {"ok": ok, "data": data, "error": err}
        if not ok:
            holds.append(f"{host.name}:dir_exclusion_authority_preflight_failed")
        else:
            for reason in data.get("hold_reasons") or []:
                holds.append(f"{host.name}:exclusion_authority:{reason}")
            if data.get("status") != REQUIRED_EXCLUSION_STATUS:
                holds.append(f"{host.name}:exclusion_authority:not_ready")
            if not _is_strict_int(data.get("policy_generation")) or data["policy_generation"] <= 0:
                holds.append(f"{host.name}:exclusion_authority:policy_generation_missing")
            if not _is_hex64(data.get("policy_sha256")):
                holds.append(f"{host.name}:exclusion_authority:policy_sha256_missing")

    return {
        "host": host.name,
        "repository_id": host.repository_id,
        "pool_id": host.pool_id,
        "ready": len(holds) == 0,
        "hold_reasons": holds,
        "checks": checks,
    }


def run_preflight(manifest: AcceptanceManifest, runner: Runner) -> dict[str, Any]:
    """Run strictly read-only readiness checks across both hosts and the writer.

    A preflight-only result NEVER reports `executed: true` or `passed: true`.
    """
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

    is_ready = len(holds) == 0
    return {
        "evidence_class": EVIDENCE_READINESS,
        "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "topology": manifest_topology(manifest),
        "writer_status": {"ok": ok, "data": writer_status, "error": err},
        "hosts": hosts,
        "result": "ready" if is_ready else "held",
        "ready": is_ready,
        "executed": False,
        "passed": False,
        "hold_reasons": holds,
    }


def build_outcome_template(manifest: AcceptanceManifest) -> dict[str, Any]:
    """Build an unfilled observed-outcome template bound to the manifest.

    This template intentionally fails `verify_observed_outcome` until an operator
    sets `template_status` to `"observed_complete"` and fills every field from
    verified runtime evidence on disposable hosts.
    """
    topo = manifest_topology(manifest)
    host_platform_tpl = {
        "os_id": "debian",
        "os_version_id": "13",
        "kernel_release": "<uname -r e.g. 6.12.x>",
        "incus_client_version": "7.0.2",
        "incus_server_version": "7.0.2",
        "garm_version": "v0.2.2",
        "cgroup_fstype": "cgroup2fs",
        "outer_fstype": "ext4",
        "inner_fstype": "ext4",
    }
    return {
        "evidence_class": EVIDENCE_OBSERVED,
        "template_status": "UNFILLED_TEMPLATE",
        "recorded_at": "<RFC3339 UTC timestamp when observed record was finalized>",
        "topology": topo,
        "environment": {
            "git_sha": f"<40-char lowercase hex git commit SHA; MUST equal manifest expected_revision {manifest.expected_revision}>",
            "runner_release": PINNED_RUNNER_RELEASE,
            "runner_arch": "x64",
            "runner_archive_sha256": APPROVED_RUNNER_ARCHIVES["x64"],
            "protocol_profile": PINNED_PROTOCOL_PROFILE,
            "workflow_lane": REQUIRED_WORKFLOW_LANE,
            "allowed_workflow_ids": [0],
            "binary_digests": {name: "<64-char lowercase hex sha256; MUST equal the reviewed manifest digest>" for name in REQUIRED_BINARIES},
            "host_a_platform": dict(host_platform_tpl),
            "host_b_platform": dict(host_platform_tpl),
        },
        "readiness_record": "<paste exact JSON output of `run_acceptance.py --mode preflight` with result=='ready'>",
        "baseline": {
            "observed_at": "<RFC3339 UTC>",
            "activated": True,
            "fenced": False,
            "retirement_custody_ready": True,
            "group_runners": 0,
            "pool_a_runners": 0,
            "pool_b_runners": 0,
        },
        "turnover": {
            "a_active": {
                "host": manifest.host_a.name,
                "repository_id": manifest.host_a.repository_id,
                "pool_id": manifest.host_a.pool_id,
                "allocation_sha256": "<64-hex>",
                "original_sha256": "<64-hex>",
                "request_key": "<64-hex>",
                "runner_id": 0,
                "runner_name": "<original stock GARM runner name>",
                "create_claim": "<64-hex>",
                "start_claim": "<64-hex>",
                "broker_commissioned_before_start": True,
                "started_at": "<RFC3339 UTC>",
                "create_count": 1,
                "start_count": 1,
                "pool_a_runners": 1,
                "pool_b_runners": 0,
                "group_runners": 1,
            },
            "b_waiting": {
                "host": manifest.host_b.name,
                "repository_id": manifest.host_b.repository_id,
                "pool_id": manifest.host_b.pool_id,
                "queued_at": "<RFC3339 UTC>",
                "observed_waiting_at": "<RFC3339 UTC>",
                "pool_b_runners": 0,
                "group_runners": 1,
                "host_b_create_count": 0,
                "reason": "shared_group_cap_reached",
            },
            "a_job": {
                "repository_numeric_id": 0,
                "workflow_id": 0,
                "run_id": 0,
                "run_attempt": 1,
                "job_id": 0,
                "runner_id": 0,
                "status": "completed",
                "assigned_at": "<RFC3339 UTC>",
                "completed_at": "<RFC3339 UTC>",
            },
            "a_intake_fence": {
                "version": REQUIRED_INTAKE_FENCE_VERSION,
                "broker_state": "settled",
                "original_sha256": "<64-hex>",
                "allocation_sha256": "<64-hex>",
                "runner_id": 0,
                "repository_numeric_id": 0,
                "workflow_id": 0,
                "run_id": 0,
                "run_attempt": 1,
                "job_id": 0,
                "fence_id": "<64-hex>",
                "local_settlement_sha256": "<64-hex>",
                "accepted_assignment_count": 1,
                "completion_committed": True,
                "mediated_egress_verified": True,
                "mediation_ca_verified": True,
                "continuity_verified": True,
                "continuity_digest": "<64-hex>",
                "continuity_version": REQUIRED_CONTINUITY_VERSION,
                "continuity_mechanism": REQUIRED_CONTINUITY_MECHANISM,
                "continuity_lease_id": "<64-hex>",
                "continuity_enforcement_sha256": "<64-hex>",
                "continuity_started_at": "<RFC3339 UTC>",
                "continuity_through": "<RFC3339 UTC>",
                "closed_at": "<RFC3339 UTC>",
                "observed_at": "<RFC3339 UTC>",
                "expires_at": "<RFC3339 UTC>",
                "anchor_epoch": 2,
                "anchor_checkpoint_sha256": "<64-hex>",
            },
            "a_process_retirement": {
                "original_sha256": "<64-hex>",
                "allocation_sha256": "<64-hex>",
                "stop_claim": "<64-hex>",
                "delete_claim": "<64-hex>",
                "delete_operation": "<UUID>",
                "delete_outcome": "succeeded",
                "pid_namespace_ended": True,
                "cgroup_removed": True,
                "stop_count": 1,
                "delete_count": 1,
                "completed_at": "<RFC3339 UTC>",
            },
            "a_storage_retirement": {
                "original_sha256": "<64-hex>",
                "allocation_sha256": "<64-hex>",
                "policy_generation": 1,
                "exclusion_policy_sha256": "<64-hex>",
                "delete_claim": "<64-hex>",
                "delete_operation": "<UUID>",
                "loop_result": STORAGE_RETIREMENT_LOOP_RESULT,
                "backing_result": STORAGE_RETIREMENT_BACKING_RESULT,
                "surviving_references_result": STORAGE_RETIREMENT_REFERENCES_RESULT,
                "physical_withdraw_count": 1,
                "receipt_checkpoint_sha256": "<64-hex>",
                "independent_custodian_checkpoint_sha256": "<64-hex>",
                "completed_at": "<RFC3339 UTC>",
            },
            "a_release": {
                "original_sha256": "<64-hex>",
                "request_key": "<64-hex>",
                "release_id": "<64-hex>",
                "release_count": 1,
                "released_at": "<RFC3339 UTC>",
                "post_release_pool_a_runners": 0,
                "post_release_group_runners": 0,
            },
            "b_started": {
                "host": manifest.host_b.name,
                "repository_id": manifest.host_b.repository_id,
                "pool_id": manifest.host_b.pool_id,
                "allocation_sha256": "<64-hex>",
                "original_sha256": "<64-hex>",
                "request_key": "<64-hex>",
                "runner_id": 0,
                "runner_name": "<original stock GARM runner name for B>",
                "create_claim": "<64-hex>",
                "start_claim": "<64-hex>",
                "broker_commissioned_before_start": True,
                "started_at": "<RFC3339 UTC>",
                "create_count": 1,
                "start_count": 1,
                "pool_a_runners": 0,
                "pool_b_runners": 1,
                "group_runners": 1,
            },
        },
        "controller_receipts": {
            "host_a": {
                "allocation_sha256": "<64-hex; must equal turnover.a_active.allocation_sha256>",
                "original_sha256": "<64-hex; must equal turnover.a_active.original_sha256>",
                "request_key": "<64-hex; must equal turnover.a_active.request_key>",
                "placement_receipt_sha256": "<64-hex writer placement receipt (dir_allocation_bound_at_placement)>",
                "release_receipt_sha256": "<64-hex writer atomic release receipt>",
                "release_id": "<64-hex; must equal turnover.a_release.release_id>",
                "released_original_sha256": "<64-hex; must equal turnover.a_release.original_sha256>",
                "released_request_key": "<64-hex; must equal turnover.a_release.request_key>",
                "storage_terminal_record_sha256": "<64-hex custodian terminal receipt record digest>",
                "custodian_checkpoint_sha256": "<64-hex; must equal independent custodian checkpoint>",
                "storage_delete_claim": "<64-hex; must equal storage retirement delete_claim>",
                "storage_delete_operation": "<UUID; must equal storage retirement delete_operation>",
            },
            "host_b": {
                "allocation_sha256": "<64-hex; must equal turnover.b_started.allocation_sha256>",
                "original_sha256": "<64-hex; must equal turnover.b_started.original_sha256>",
                "request_key": "<64-hex; must equal turnover.b_started.request_key>",
                "placement_receipt_sha256": "<64-hex writer placement receipt (dir_allocation_bound_at_placement)>",
            },
        },
        "failure_cases": {
            "lost_ack": {                "injected_phase": "spend_ack",
                "observed_at": "<RFC3339 UTC>",
                "original_sha256": "<64-hex>",
                "allocation_sha256": "<64-hex>",
                "reconciled_via_readback": True,
                "same_operation_id_preserved": True,
                "unauthorized_physical_writes": 0,
                "false_releases": 0,
                "charge_preserved_while_ambiguous": True,
                "final_release_count": 1,
            },
            "restart_restore": {
                "observed_at": "<RFC3339 UTC>",
                "original_sha256": "<64-hex>",
                "allocation_sha256": "<64-hex>",
                "original_binding": {
                    "allocation_sha256": "<64-hex; fresh original, distinct from lost_ack>",
                    "original_sha256": "<64-hex; fresh original>",
                    "request_key": "<64-hex>",
                    "storage_terminal_record_sha256": "<64-hex custodian terminal record digest for this original>",
                },
                "restored_stale_writer_epoch": 1,
                "current_fence_epoch": 2,
                "rollback_rejected": True,
                "second_physical_attempt_blocked": True,
                "unauthorized_physical_writes": 0,
                "false_releases": 0,
                "charge_preserved_while_ambiguous": True,
                "final_release_count": 1,
            },
        },
    }


def _is_bool(val: Any) -> bool:
    return isinstance(val, bool)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _eq_int(obj: dict[str, Any], key: str, expected: int) -> bool:
    val = obj.get(key)
    return _is_strict_int(val) and val == expected


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val))


def _is_hex40(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX40_RE.match(val))


def _is_uuid(val: Any) -> bool:
    return isinstance(val, str) and bool(_UUID_RE.match(val))


def _parse_ts(val: Any) -> datetime.datetime | None:
    if not isinstance(val, str) or not val.strip():
        return None
    s = val.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(datetime.timezone.utc)


def _find_false_success_markers(obj: Any, path: str = "evidence") -> list[str]:
    """Detect skipped checks, mocks, or missing host capabilities anywhere in evidence."""
    found: list[str] = []
    if isinstance(obj, dict):
        if obj.get("skipped") is True or obj.get("status") == "skipped":
            found.append(f"{path}: skipped check never counts as installed acceptance")
        if obj.get("mock") is True or obj.get("evidence_class") in ("mock_unit_test", "local_go_race_test"):
            found.append(f"{path}: mock or local fixture evidence never counts as installed acceptance")
        if obj.get("eligible_for_shared_scaling") is False:
            found.append(f"{path}: ineligible host cannot pass installed acceptance")
        for cap_key in ("missing_capabilities", "missing_items"):
            val = obj.get(cap_key)
            if isinstance(val, list) and len(val) > 0:
                found.append(f"{path}.{cap_key}: missing host capability cannot pass installed acceptance")
        for k, v in obj.items():
            found.extend(_find_false_success_markers(v, f"{path}.{k}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            found.extend(_find_false_success_markers(item, f"{path}[{idx}]"))
    return found


def _check_scenario_binding(
    scenario: str,
    item: dict[str, Any],
    a_active: dict[str, Any],
    b_started: dict[str, Any],
    seen_origins: set[str],
    fail: Callable[[str], None],
) -> None:
    """Bind a failure-injection scenario to its exact fresh original and the
    receipts of that original's operation. The mandatory injections run on
    fresh disposable originals, so their identities must differ from the
    turnover originals and from every other scenario."""
    binding = item.get("original_binding")
    if not isinstance(binding, dict):
        fail(f"failure_cases.{scenario}.original_binding must be an object")
        return
    for field in ("allocation_sha256", "original_sha256", "request_key", "storage_terminal_record_sha256"):
        if not _is_hex64(binding.get(field)):
            fail(f"failure_cases.{scenario}.original_binding.{field} must be a 64-char lowercase hex digest")
    for field in ("allocation_sha256", "original_sha256"):
        value = binding.get(field)
        if value == a_active.get(field if field != "original_sha256" else "original_sha256"):
            fail(f"failure_cases.{scenario} reused turnover.a_active {field}; injections must use a fresh original")
        if value == b_started.get("allocation_sha256") and field == "allocation_sha256":
            fail(f"failure_cases.{scenario} reused turnover.b_started allocation; injections must use a fresh original")
    origin = str(binding.get("original_sha256", ""))
    if origin in seen_origins:
        fail(f"failure_cases.{scenario} reused another scenario's fresh original")
    if origin:
        seen_origins.add(origin)


def verify_observed_outcome(
    manifest: AcceptanceManifest,
    evidence: Any,
    *,
    max_readiness_age_seconds: int = DEFAULT_MAX_READINESS_AGE_SECONDS,
    now: datetime.datetime | None = None,
) -> tuple[int, dict[str, Any]]:
    """Strictly verify an observed disposable installed acceptance record.

    A passing result here proves manifest/JSON consistency only: shapes,
    digests, bindings, ordering and the reviewed-revision/digest equality.
    Independent authentication of binary measurements, signed receipts and
    GitHub job evidence remains a separate, operator-owned step and is
    reported as such in evidence_assessment.
    """
    verified_at = (now or datetime.datetime.now(datetime.timezone.utc)).astimezone(datetime.timezone.utc)
    failures: list[str] = []

    def fail(msg: str) -> None:
        failures.append(msg)

    if not isinstance(evidence, dict):
        fail("evidence must be a JSON object")
        report = {
            "evidence_class": EVIDENCE_VERIFICATION,
            "observed_evidence_class": None,
            "result": "failed",
            "executed": False,
            "passed": False,
            "failures": failures,
            "verified_at": verified_at.isoformat(),
        }
        return 1, report

    obs_class = evidence.get("evidence_class")
    template_status = evidence.get("template_status")
    executed = obs_class == EVIDENCE_OBSERVED and template_status == "observed_complete"

    if obs_class != EVIDENCE_OBSERVED:
        fail(f"unsupported evidence_class {obs_class!r}; only {EVIDENCE_OBSERVED!r} counts as installed acceptance")
    if template_status != "observed_complete":
        fail(f"template_status must be 'observed_complete', got {template_status!r}")
    for marker in _find_false_success_markers(evidence):
        fail(marker)

    recorded_at = _parse_ts(evidence.get("recorded_at"))
    if recorded_at is None:
        fail("recorded_at must be a valid timezone-aware RFC3339 timestamp")
    elif (recorded_at - verified_at).total_seconds() > MAX_FUTURE_SKEW_SECONDS:
        fail("recorded_at is in the future")

    def check_not_future(label: str, ts: datetime.datetime | None) -> None:
        if ts is not None and recorded_at is not None:
            if (ts - recorded_at).total_seconds() > MAX_FUTURE_SKEW_SECONDS:
                fail(f"{label} is after recorded_at")

    # 1. Topology match
    expected_topo = manifest_topology(manifest)
    if evidence.get("topology") != expected_topo:
        fail("topology does not match manifest (two distinct hosts, two distinct repos/pools, shared cap 1, warm idle 0)")

    # 2. Environment & supported platform versions, bound to the exact reviewed
    # candidate: the installed revision must equal the manifest's expected
    # revision and every installed binary digest must equal the reviewed
    # digest. Stale or mismatched builds can never qualify.
    env = evidence.get("environment")
    allowed_wf_ids: list[int] = []
    allowed_repo_ids: list[int] = []
    if not isinstance(env, dict):
        fail("missing environment object")
    else:
        if not _is_hex40(env.get("git_sha")):
            fail("environment.git_sha must be a 40-char lowercase hex SHA")
        elif env.get("git_sha") != manifest.expected_revision:
            fail("environment.git_sha does not match the manifest expected_revision (stale or unreviewed build)")
        if env.get("runner_release") != PINNED_RUNNER_RELEASE:
            fail(f"environment.runner_release must equal pinned GitHub-accepted release {PINNED_RUNNER_RELEASE!r}")
        arch = env.get("runner_arch")
        if not isinstance(arch, str) or arch not in APPROVED_RUNNER_ARCHIVES:
            fail(f"environment.runner_arch must be one of {sorted(APPROVED_RUNNER_ARCHIVES.keys())}")
        elif env.get("runner_archive_sha256") != APPROVED_RUNNER_ARCHIVES[arch]:
            fail("environment.runner_archive_sha256 does not match pinned official actions/runner archive SHA-256")
        if env.get("protocol_profile") != PINNED_PROTOCOL_PROFILE:
            fail(f"environment.protocol_profile must equal {PINNED_PROTOCOL_PROFILE!r}")
        if env.get("workflow_lane") != REQUIRED_WORKFLOW_LANE:
            fail(f"environment.workflow_lane must be {REQUIRED_WORKFLOW_LANE!r} (arbitrary shared-CI workflows require listener/worker credential isolation)")
        wf_raw = env.get("allowed_workflow_ids")
        if not isinstance(wf_raw, list) or len(wf_raw) == 0:
            fail("environment.allowed_workflow_ids must be a non-empty sorted list of positive workflow IDs")
        else:
            prev_wf = 0
            for wf in wf_raw:
                if not _is_strict_int(wf) or wf <= 0 or wf <= prev_wf:
                    fail("environment.allowed_workflow_ids must contain strictly increasing positive integers")
                    break
                prev_wf = wf
                allowed_wf_ids.append(wf)
        repo_raw = env.get("allowed_repository_ids")
        if repo_raw is not None:
            if not isinstance(repo_raw, list) or len(repo_raw) == 0:
                fail("environment.allowed_repository_ids must be a non-empty sorted list of positive repository IDs")
            else:
                prev_repo = 0
                for rid in repo_raw:
                    if not _is_strict_int(rid) or rid <= 0 or rid <= prev_repo:
                        fail("environment.allowed_repository_ids must contain strictly increasing positive integers")
                        break
                    prev_repo = rid
                    allowed_repo_ids.append(rid)
        digests = env.get("binary_digests")
        if not isinstance(digests, dict):
            fail("environment.binary_digests must be an object")
        else:
            for bname in REQUIRED_BINARIES:
                if not _is_hex64(digests.get(bname)):
                    fail(f"environment.binary_digests.{bname} must be a 64-char lowercase hex sha256")
                elif digests[bname] != manifest.binary_digests[bname]:
                    fail(f"environment.binary_digests.{bname} does not match the reviewed manifest digest (mismatched installed build)")
            for bname in sorted(set(digests.keys()) - set(REQUIRED_BINARIES)):
                fail(f"environment.binary_digests contains unexpected binary {bname!r}")
        for pkey in ("host_a_platform", "host_b_platform"):
            plat = env.get(pkey)
            if not isinstance(plat, dict):
                fail(f"missing environment.{pkey}")
                continue
            if plat.get("os_id") != "debian" or plat.get("os_version_id") != "13":
                fail(f"environment.{pkey} must be Debian 13")
            krel = plat.get("kernel_release")
            if not isinstance(krel, str) or not krel.startswith("6.12."):
                fail(f"environment.{pkey}.kernel_release must be Linux 6.12.*")
            if plat.get("incus_client_version") != "7.0.2" or plat.get("incus_server_version") != "7.0.2":
                fail(f"environment.{pkey} must run stock Incus 7.0.2 client and server")
            if plat.get("garm_version") != "v0.2.2":
                fail(f"environment.{pkey}.garm_version must be stock GARM v0.2.2")
            if plat.get("cgroup_fstype") != "cgroup2fs":
                fail(f"environment.{pkey}.cgroup_fstype must be cgroup2fs")
            if plat.get("outer_fstype") != "ext4" or plat.get("inner_fstype") != "ext4":
                fail(f"environment.{pkey} must use ext4 outer and inner filesystems")

    # 3. Embedded readiness record (must be ready, zero holds, matching topology, non-stale)
    readiness = evidence.get("readiness_record")
    readiness_ts: datetime.datetime | None = None
    readiness_exclusion_alloc: dict[str, str] = {}
    readiness_exclusion_policy_gen: dict[str, int] = {}
    readiness_exclusion_policy_sha: dict[str, str] = {}
    if not isinstance(readiness, dict):
        fail("missing readiness_record object")
    else:
        if readiness.get("evidence_class") != EVIDENCE_READINESS:
            fail(f"readiness_record.evidence_class must be {EVIDENCE_READINESS!r}")
        if readiness.get("result") != "ready" or readiness.get("ready") is not True:
            fail("readiness_record must have result=='ready' and ready==true")
        if readiness.get("executed") is not False or readiness.get("passed") is not False:
            fail("readiness_record must keep executed==false and passed==false")
        holds = readiness.get("hold_reasons")
        if not isinstance(holds, list) or len(holds) != 0:
            fail("readiness_record has non-empty hold_reasons")
        if readiness.get("topology") != expected_topo:
            fail("readiness_record.topology does not match manifest")
        reports = readiness.get("hosts")
        if not isinstance(reports, list) or len(reports) != 2:
            fail("readiness_record.hosts must include both exact owner egress preflights")
        else:
            for host in (manifest.host_a, manifest.host_b):
                matching = [r for r in reports if isinstance(r, dict) and r.get("host") == host.name
                            and r.get("repository_id") == host.repository_id and r.get("pool_id") == host.pool_id]
                checks = matching[0].get("checks") if len(matching) == 1 and matching[0].get("ready") is True else None
                if not isinstance(checks, dict):
                    fail(f"readiness_record.hosts missing ready checks for {host.name}")
                    continue
                owner = checks.get("dir_owner")
                if not isinstance(owner, dict) or owner.get("ok") is not True or not _owner_egress_ready(owner.get("data")):
                    fail(f"readiness_record.hosts missing ready exclusive egress for {host.name}")
                # REQUIRED onboarding evidence: missing, skipped, failed,
                # ineligible, or wrong-host onboarding never qualifies a host.
                onboarding = checks.get("host_onboarding")
                if not isinstance(onboarding, dict) or onboarding.get("ok") is not True:
                    fail(f"readiness_record.hosts missing passing host_onboarding for {host.name}")
                else:
                    odata = onboarding.get("data")
                    if not isinstance(odata, dict) or odata.get("eligible_for_shared_scaling") is not True:
                        fail(f"readiness_record.hosts onboarding not eligible for shared scaling for {host.name}")
                    elif isinstance(odata.get("host"), str) and odata["host"] and odata["host"] != host.name:
                        fail(f"readiness_record.hosts onboarding evidence bound to the wrong host for {host.name}")
                # REQUIRED independent exclusion authority evidence: an
                # observation-only authority or wrong/stale allocation binding
                # never qualifies a host for the controlled live lane.
                exclusion = checks.get("dir_exclusion_authority")
                if not isinstance(exclusion, dict) or exclusion.get("ok") is not True:
                    fail(f"readiness_record.hosts missing passing dir_exclusion_authority for {host.name}")
                else:
                    edata = exclusion.get("data")
                    if not isinstance(edata, dict) or edata.get("status") != REQUIRED_EXCLUSION_STATUS:
                        fail(f"readiness_record.hosts exclusion authority not commissioned ready for {host.name}")
                    elif edata.get("hold_reasons"):
                        fail(f"readiness_record.hosts exclusion authority reports hold reasons for {host.name}")
                    else:
                        alloc = edata.get("allocation_sha256")
                        if not _is_hex64(alloc):
                            fail(f"readiness_record.hosts exclusion authority allocation binding invalid for {host.name}")
                        else:
                            readiness_exclusion_alloc[host.name] = alloc
                        pgen = edata.get("policy_generation")
                        if not _is_strict_int(pgen) or pgen <= 0:
                            fail(f"readiness_record.hosts exclusion authority policy_generation invalid for {host.name}")
                        else:
                            readiness_exclusion_policy_gen[host.name] = pgen
                        psha = edata.get("policy_sha256")
                        if not _is_hex64(psha):
                            fail(f"readiness_record.hosts exclusion authority policy_sha256 invalid for {host.name}")
                        else:
                            readiness_exclusion_policy_sha[host.name] = psha
        readiness_ts = _parse_ts(readiness.get("recorded_at"))
        if readiness_ts is None:
            fail("readiness_record.recorded_at must be a valid RFC3339 timestamp")
        check_not_future("readiness_record.recorded_at", readiness_ts)

    # 4. Baseline status before turnover
    baseline = evidence.get("baseline")
    baseline_ts: datetime.datetime | None = None
    if not isinstance(baseline, dict):
        fail("missing baseline object")
    else:
        baseline_ts = _parse_ts(baseline.get("observed_at"))
        if baseline_ts is None:
            fail("baseline.observed_at must be a valid RFC3339 timestamp")
        check_not_future("baseline.observed_at", baseline_ts)
        if readiness_ts is not None and baseline_ts is not None:
            age = (baseline_ts - readiness_ts).total_seconds()
            if age < 0:
                fail("baseline.observed_at precedes readiness_record.recorded_at")
            elif age > max_readiness_age_seconds:
                fail(f"readiness_record is stale ({int(age)}s > {max_readiness_age_seconds}s before baseline)")
        if baseline.get("activated") is not True:
            fail("baseline.activated must be true")
        if baseline.get("fenced") is not False:
            fail("baseline.fenced must be false")
        if baseline.get("retirement_custody_ready") is not True:
            fail("baseline.retirement_custody_ready must be true")
        for cnt in ("group_runners", "pool_a_runners", "pool_b_runners"):
            if not _is_strict_int(baseline.get(cnt)) or baseline.get(cnt) != 0:
                fail(f"baseline.{cnt} must be 0")

    # 5. Turnover causality, identity binding, intake settlement, original retirement, single release, B start
    turnover = evidence.get("turnover")
    a_rel_data: dict = {}
    a_stor_data: dict = {}
    if not isinstance(turnover, dict):
        fail("missing turnover object")
    else:
        a_act = turnover.get("a_active")
        b_wait = turnover.get("b_waiting")
        a_job = turnover.get("a_job")
        a_fence = turnover.get("a_intake_fence")
        a_proc = turnover.get("a_process_retirement")
        a_stor = turnover.get("a_storage_retirement")
        a_rel = turnover.get("a_release")
        b_start = turnover.get("b_started")
        a_act_data = a_act if isinstance(a_act, dict) else {}
        b_start_data = b_start if isinstance(b_start, dict) else {}

        a_started_at: datetime.datetime | None = None
        a_orig = ""
        a_alloc = ""
        a_req_key = ""
        a_runner_id = 0
        a_create_claim = ""
        a_start_claim = ""
        a_rel_data = a_rel if isinstance(a_rel, dict) else {}
        a_stor_data = a_stor if isinstance(a_stor, dict) else {}

        # 5a. A active and owns the only slot
        if not isinstance(a_act, dict):
            fail("missing turnover.a_active")
        else:
            if a_act.get("host") != manifest.host_a.name:
                fail("turnover.a_active.host does not match manifest.host_a.name")
            if a_act.get("repository_id") != manifest.host_a.repository_id:
                fail("turnover.a_active.repository_id does not match manifest.host_a.repository_id")
            if a_act.get("pool_id") != manifest.host_a.pool_id:
                fail("turnover.a_active.pool_id does not match manifest.host_a.pool_id")
            for f in ("allocation_sha256", "original_sha256", "request_key", "create_claim", "start_claim"):
                if not _is_hex64(a_act.get(f)):
                    fail(f"turnover.a_active.{f} must be a 64-char lowercase hex digest")
            a_orig = str(a_act.get("original_sha256", ""))
            a_alloc = str(a_act.get("allocation_sha256", ""))
            if _is_hex64(a_alloc):
                bound = readiness_exclusion_alloc.get(manifest.host_a.name)
                if bound and bound != a_alloc:
                    fail("turnover.a_active.allocation_sha256 does not match the commissioned exclusion authority binding")
            a_req_key = str(a_act.get("request_key", ""))
            a_create_claim = str(a_act.get("create_claim", ""))
            a_start_claim = str(a_act.get("start_claim", ""))
            if not _is_strict_int(a_act.get("runner_id")) or a_act["runner_id"] <= 0:
                fail("turnover.a_active.runner_id must be a positive integer")
            else:
                a_runner_id = a_act["runner_id"]
            if not isinstance(a_act.get("runner_name"), str) or not a_act["runner_name"].strip():
                fail("turnover.a_active.runner_name must be non-empty")
            if not _eq_int(a_act, "create_count", 1) or not _eq_int(a_act, "start_count", 1):
                fail("turnover.a_active must record create_count==1 and start_count==1")
            if a_act.get("broker_commissioned_before_start") is not True:
                fail("turnover.a_active.broker_commissioned_before_start must be true")
            if not _eq_int(a_act, "pool_a_runners", 1) or not _eq_int(a_act, "pool_b_runners", 0) or not _eq_int(a_act, "group_runners", 1):
                fail("turnover.a_active must show pool_a_runners==1, pool_b_runners==0, group_runners==1")
            a_started_at = _parse_ts(a_act.get("started_at"))
            if a_started_at is None:
                fail("turnover.a_active.started_at must be a valid RFC3339 timestamp")
            check_not_future("turnover.a_active.started_at", a_started_at)
            if baseline_ts is not None and a_started_at is not None and a_started_at < baseline_ts:
                fail("turnover.a_active.started_at precedes baseline.observed_at")

        # 5b. B waiting while A owns the slot
        b_wait_ts: datetime.datetime | None = None
        if not isinstance(b_wait, dict):
            fail("missing turnover.b_waiting")
        else:
            if b_wait.get("host") != manifest.host_b.name:
                fail("turnover.b_waiting.host does not match manifest.host_b.name")
            if b_wait.get("repository_id") != manifest.host_b.repository_id:
                fail("turnover.b_waiting.repository_id does not match manifest.host_b.repository_id")
            if b_wait.get("pool_id") != manifest.host_b.pool_id:
                fail("turnover.b_waiting.pool_id does not match manifest.host_b.pool_id")
            if not _eq_int(b_wait, "pool_b_runners", 0) or not _eq_int(b_wait, "group_runners", 1) or not _eq_int(b_wait, "host_b_create_count", 0):
                fail("turnover.b_waiting must show pool_b_runners==0, group_runners==1, host_b_create_count==0")
            if not isinstance(b_wait.get("reason"), str) or not b_wait["reason"].strip():
                fail("turnover.b_waiting.reason must be non-empty")
            b_queued_at = _parse_ts(b_wait.get("queued_at"))
            b_wait_ts = _parse_ts(b_wait.get("observed_waiting_at"))
            if b_queued_at is None or b_wait_ts is None:
                fail("turnover.b_waiting timestamps must be valid RFC3339")
            check_not_future("turnover.b_waiting.observed_waiting_at", b_wait_ts)
            if b_queued_at is not None and b_wait_ts is not None and b_wait_ts < b_queued_at:
                fail("turnover.b_waiting.observed_waiting_at precedes queued_at")
            if a_started_at is not None and b_wait_ts is not None and b_wait_ts < a_started_at:
                fail("turnover.b_waiting.observed_waiting_at precedes a_active.started_at")

        # 5c. A actual GitHub job assignment & completion (post-START)
        a_job_completed_at: datetime.datetime | None = None
        if not isinstance(a_job, dict):
            fail("missing turnover.a_job")
        else:
            for numf in ("repository_numeric_id", "workflow_id", "run_id", "run_attempt", "job_id", "runner_id"):
                if not _is_strict_int(a_job.get(numf)) or a_job[numf] <= 0:
                    fail(f"turnover.a_job.{numf} must be a positive integer")
            if a_runner_id and a_job.get("runner_id") != a_runner_id:
                fail("turnover.a_job.runner_id does not match a_active.runner_id")
            if allowed_wf_ids and _is_strict_int(a_job.get("workflow_id")) and a_job["workflow_id"] not in allowed_wf_ids:
                fail("turnover.a_job.workflow_id is not in environment.allowed_workflow_ids (controlled_test_lane violation)")
            if allowed_repo_ids and _is_strict_int(a_job.get("repository_numeric_id")) and a_job["repository_numeric_id"] not in allowed_repo_ids:
                fail("turnover.a_job.repository_numeric_id is not in environment.allowed_repository_ids")
            if a_job.get("status") != "completed":
                fail("turnover.a_job.status must be 'completed'")
            assigned_at = _parse_ts(a_job.get("assigned_at"))
            a_job_completed_at = _parse_ts(a_job.get("completed_at"))
            if assigned_at is None or a_job_completed_at is None:
                fail("turnover.a_job timestamps must be valid RFC3339")
            check_not_future("turnover.a_job.completed_at", a_job_completed_at)
            if a_started_at is not None and assigned_at is not None and assigned_at < a_started_at:
                fail("turnover.a_job.assigned_at precedes a_active.started_at (job assignment must occur after START)")
            if assigned_at is not None and a_job_completed_at is not None and a_job_completed_at < assigned_at:
                fail("turnover.a_job.completed_at precedes assigned_at")

        # 5d. A enforced intake closure & settlement fence
        a_fence_closed_at: datetime.datetime | None = None
        if not isinstance(a_fence, dict):
            fail("missing turnover.a_intake_fence")
        else:
            if a_fence.get("version") != REQUIRED_INTAKE_FENCE_VERSION:
                fail(f"turnover.a_intake_fence.version must be {REQUIRED_INTAKE_FENCE_VERSION!r}")
            if a_fence.get("broker_state") != "settled":
                fail("turnover.a_intake_fence.broker_state must be 'settled'")
            if not _eq_int(a_fence, "accepted_assignment_count", 1):
                fail("turnover.a_intake_fence.accepted_assignment_count must be 1")
            if a_fence.get("completion_committed") is not True:
                fail("turnover.a_intake_fence.completion_committed must be true")
            if a_fence.get("mediated_egress_verified") is not True:
                fail("turnover.a_intake_fence.mediated_egress_verified must be true")
            if a_fence.get("mediation_ca_verified") is not True:
                fail("turnover.a_intake_fence.mediation_ca_verified must be true")
            if a_fence.get("continuity_verified") is not True:
                fail("turnover.a_intake_fence.continuity_verified must be true")
            if a_fence.get("continuity_version") != REQUIRED_CONTINUITY_VERSION:
                fail("turnover.a_intake_fence.continuity_version must record the independent v2 proof")
            if a_fence.get("continuity_mechanism") != REQUIRED_CONTINUITY_MECHANISM:
                fail("turnover.a_intake_fence.continuity_mechanism must record exclusive private egress")
            for field in ("continuity_lease_id", "continuity_enforcement_sha256"):
                if not _is_hex64(a_fence.get(field)):
                    fail(f"turnover.a_intake_fence.{field} must be a 64-char lowercase hex digest")
            if not _is_hex64(a_fence.get("continuity_digest")):
                fail("turnover.a_intake_fence.continuity_digest must be a 64-char lowercase hex digest")
            if a_orig and a_fence.get("original_sha256") != a_orig:
                fail("turnover.a_intake_fence.original_sha256 does not match a_active.original_sha256")
            if a_alloc and a_fence.get("allocation_sha256") != a_alloc:
                fail("turnover.a_intake_fence.allocation_sha256 does not match a_active.allocation_sha256")
            if a_runner_id and a_fence.get("runner_id") != a_runner_id:
                fail("turnover.a_intake_fence.runner_id does not match a_active.runner_id")
            if isinstance(a_job, dict):
                for jf in ("repository_numeric_id", "workflow_id", "run_id", "run_attempt", "job_id"):
                    if a_fence.get(jf) != a_job.get(jf):
                        fail(f"turnover.a_intake_fence.{jf} does not match turnover.a_job.{jf}")
            for hf in ("fence_id", "local_settlement_sha256", "anchor_checkpoint_sha256"):
                if not _is_hex64(a_fence.get(hf)):
                    fail(f"turnover.a_intake_fence.{hf} must be a 64-char lowercase hex digest")
            if not _is_strict_int(a_fence.get("anchor_epoch")) or a_fence["anchor_epoch"] < 2:
                fail("turnover.a_intake_fence.anchor_epoch must be >= 2 (settled anchor advancement)")
            a_fence_closed_at = _parse_ts(a_fence.get("closed_at"))
            c_started = _parse_ts(a_fence.get("continuity_started_at"))
            c_through = _parse_ts(a_fence.get("continuity_through"))
            if c_started is None or c_through is None or c_through < c_started:
                fail("turnover.a_intake_fence continuity interval must be ordered RFC3339 timestamps")
            if a_started_at is not None and c_started is not None and c_started >= a_started_at:
                fail("turnover.a_intake_fence continuity interval must start before A's START")
            if a_fence_closed_at is not None and c_through is not None and c_through < a_fence_closed_at:
                fail("turnover.a_intake_fence continuity interval must cover intake closure")
            f_obs = _parse_ts(a_fence.get("observed_at"))
            f_exp = _parse_ts(a_fence.get("expires_at"))
            if a_fence_closed_at is None or f_obs is None or f_exp is None:
                fail("turnover.a_intake_fence timestamps must be valid RFC3339")
            check_not_future("turnover.a_intake_fence.observed_at", f_obs)
            if a_job_completed_at is not None and a_fence_closed_at is not None and a_fence_closed_at < a_job_completed_at:
                fail("turnover.a_intake_fence.closed_at precedes a_job.completed_at")
            if a_fence_closed_at is not None and f_obs is not None and f_obs < a_fence_closed_at:
                fail("turnover.a_intake_fence.observed_at precedes closed_at")
            if f_obs is not None and f_exp is not None:
                life = (f_exp - f_obs).total_seconds()
                if life <= 0 or life > MAX_INTAKE_FENCE_LIFETIME_SECONDS:
                    fail(f"turnover.a_intake_fence validity window must be in (0, {MAX_INTAKE_FENCE_LIFETIME_SECONDS}]s")

        # 5e. A original process retirement
        a_proc_completed_at: datetime.datetime | None = None
        a_del_claim = ""
        a_del_op = ""
        if not isinstance(a_proc, dict):
            fail("missing turnover.a_process_retirement")
        else:
            if a_orig and a_proc.get("original_sha256") != a_orig:
                fail("turnover.a_process_retirement.original_sha256 does not match a_active.original_sha256")
            if a_alloc and a_proc.get("allocation_sha256") != a_alloc:
                fail("turnover.a_process_retirement.allocation_sha256 does not match a_active.allocation_sha256")
            if not _is_hex64(a_proc.get("stop_claim")) or not _is_hex64(a_proc.get("delete_claim")):
                fail("turnover.a_process_retirement stop_claim and delete_claim must be 64-char hex digests")
            if not _is_uuid(a_proc.get("delete_operation")):
                fail("turnover.a_process_retirement.delete_operation must be a UUID")
            a_del_claim = str(a_proc.get("delete_claim", ""))
            a_del_op = str(a_proc.get("delete_operation", ""))
            if a_proc.get("delete_outcome") != "succeeded":
                fail("turnover.a_process_retirement.delete_outcome must be 'succeeded'")
            if a_proc.get("pid_namespace_ended") is not True or a_proc.get("cgroup_removed") is not True:
                fail("turnover.a_process_retirement must prove pid_namespace_ended==true and cgroup_removed==true")
            if not _eq_int(a_proc, "stop_count", 1) or not _eq_int(a_proc, "delete_count", 1):
                fail("turnover.a_process_retirement must record stop_count==1 and delete_count==1")
            a_proc_completed_at = _parse_ts(a_proc.get("completed_at"))
            if a_proc_completed_at is None:
                fail("turnover.a_process_retirement.completed_at must be a valid RFC3339 timestamp")
            check_not_future("turnover.a_process_retirement.completed_at", a_proc_completed_at)
            if a_fence_closed_at is not None and a_proc_completed_at is not None and a_proc_completed_at < a_fence_closed_at:
                fail("turnover.a_process_retirement.completed_at precedes intake fence closure")

        # 5f. A original storage retirement
        a_stor_completed_at: datetime.datetime | None = None
        if not isinstance(a_stor, dict):
            fail("missing turnover.a_storage_retirement")
        else:
            if a_orig and a_stor.get("original_sha256") != a_orig:
                fail("turnover.a_storage_retirement.original_sha256 does not match a_active.original_sha256")
            if a_alloc and a_stor.get("allocation_sha256") != a_alloc:
                fail("turnover.a_storage_retirement.allocation_sha256 does not match a_active.allocation_sha256")
            stor_pgen = a_stor.get("policy_generation")
            if not _is_strict_int(stor_pgen) or stor_pgen <= 0:
                fail("turnover.a_storage_retirement.policy_generation must be a positive integer")
            else:
                bound_pgen = readiness_exclusion_policy_gen.get(manifest.host_a.name)
                if bound_pgen and bound_pgen != stor_pgen:
                    fail("turnover.a_storage_retirement.policy_generation does not match commissioned exclusion authority policy_generation")
            stor_psha = a_stor.get("exclusion_policy_sha256")
            if not _is_hex64(stor_psha):
                fail("turnover.a_storage_retirement.exclusion_policy_sha256 must be a 64-char lowercase hex digest")
            else:
                bound_psha = readiness_exclusion_policy_sha.get(manifest.host_a.name)
                if bound_psha and bound_psha != stor_psha:
                    fail("turnover.a_storage_retirement.exclusion_policy_sha256 does not match commissioned exclusion authority policy_sha256")
            if a_del_claim and a_stor.get("delete_claim") != a_del_claim:
                fail("turnover.a_storage_retirement.delete_claim does not match process retirement delete_claim")
            if a_del_op and a_stor.get("delete_operation") != a_del_op:
                fail("turnover.a_storage_retirement.delete_operation does not match process retirement delete_operation")
            if a_stor.get("loop_result") != STORAGE_RETIREMENT_LOOP_RESULT:
                fail("turnover.a_storage_retirement.loop_result must record the positive original loop removal")
            if a_stor.get("backing_result") != STORAGE_RETIREMENT_BACKING_RESULT:
                fail("turnover.a_storage_retirement.backing_result must record the single-link removal and final close")
            if a_stor.get("surviving_references_result") != STORAGE_RETIREMENT_REFERENCES_RESULT:
                fail("turnover.a_storage_retirement.surviving_references_result must positively establish no surviving handle")
            if not _eq_int(a_stor, "physical_withdraw_count", 1):
                fail("turnover.a_storage_retirement.physical_withdraw_count must be 1")
            rcpt_cp = a_stor.get("receipt_checkpoint_sha256")
            ind_cp = a_stor.get("independent_custodian_checkpoint_sha256")
            if not _is_hex64(rcpt_cp) or not _is_hex64(ind_cp):
                fail("turnover.a_storage_retirement checkpoint digests must be 64-char hex")
            elif rcpt_cp != ind_cp:
                fail("turnover.a_storage_retirement receipt checkpoint does not match independent custodian checkpoint")
            a_stor_completed_at = _parse_ts(a_stor.get("completed_at"))
            if a_stor_completed_at is None:
                fail("turnover.a_storage_retirement.completed_at must be a valid RFC3339 timestamp")
            check_not_future("turnover.a_storage_retirement.completed_at", a_stor_completed_at)
            if a_fence_closed_at is not None and a_stor_completed_at is not None and a_stor_completed_at < a_fence_closed_at:
                fail("turnover.a_storage_retirement.completed_at precedes intake fence closure")

        # 5g. Exactly one atomic release after both process & storage retirement
        a_released_at: datetime.datetime | None = None
        if not isinstance(a_rel, dict):
            fail("missing turnover.a_release")
        else:
            if a_orig and a_rel.get("original_sha256") != a_orig:
                fail("turnover.a_release.original_sha256 does not match a_active.original_sha256")
            if a_req_key and a_rel.get("request_key") != a_req_key:
                fail("turnover.a_release.request_key does not match a_active.request_key")
            if not _is_hex64(a_rel.get("release_id")):
                fail("turnover.a_release.release_id must be a 64-char hex digest")
            if not _eq_int(a_rel, "release_count", 1):
                fail("turnover.a_release.release_count must be exactly 1")
            if not _eq_int(a_rel, "post_release_pool_a_runners", 0) or not _eq_int(a_rel, "post_release_group_runners", 0):
                fail("turnover.a_release must leave post_release_pool_a_runners==0 and post_release_group_runners==0")
            a_released_at = _parse_ts(a_rel.get("released_at"))
            if a_released_at is None:
                fail("turnover.a_release.released_at must be a valid RFC3339 timestamp")
            check_not_future("turnover.a_release.released_at", a_released_at)
            if a_proc_completed_at is not None and a_released_at is not None and a_released_at < a_proc_completed_at:
                fail("turnover.a_release.released_at precedes process retirement completion")
            if a_stor_completed_at is not None and a_released_at is not None and a_released_at < a_stor_completed_at:
                fail("turnover.a_release.released_at precedes storage retirement completion")
            if b_wait_ts is not None and a_released_at is not None and b_wait_ts > a_released_at:
                fail("turnover.b_waiting.observed_waiting_at is after a_release.released_at")

        # 5h. B starts strictly AFTER A's atomic release with distinct incarnation
        if not isinstance(b_start, dict):
            fail("missing turnover.b_started")
        else:
            if b_start.get("host") != manifest.host_b.name:
                fail("turnover.b_started.host does not match manifest.host_b.name")
            if b_start.get("repository_id") != manifest.host_b.repository_id:
                fail("turnover.b_started.repository_id does not match manifest.host_b.repository_id")
            if b_start.get("pool_id") != manifest.host_b.pool_id:
                fail("turnover.b_started.pool_id does not match manifest.host_b.pool_id")
            for f in ("allocation_sha256", "original_sha256", "request_key", "create_claim", "start_claim"):
                if not _is_hex64(b_start.get(f)):
                    fail(f"turnover.b_started.{f} must be a 64-char lowercase hex digest")
            if _is_hex64(b_start.get("allocation_sha256")):
                bound = readiness_exclusion_alloc.get(manifest.host_b.name)
                if bound and bound != b_start["allocation_sha256"]:
                    fail("turnover.b_started.allocation_sha256 does not match the commissioned exclusion authority binding")
            if a_alloc and b_start.get("allocation_sha256") == a_alloc:
                fail("turnover.b_started reused A's allocation_sha256")
            if a_orig and b_start.get("original_sha256") == a_orig:
                fail("turnover.b_started reused A's original_sha256")
            if a_req_key and b_start.get("request_key") == a_req_key:
                fail("turnover.b_started reused A's request_key")
            if a_create_claim and b_start.get("create_claim") == a_create_claim:
                fail("turnover.b_started reused A's create_claim")
            if a_start_claim and b_start.get("start_claim") == a_start_claim:
                fail("turnover.b_started reused A's start_claim")
            if not _is_strict_int(b_start.get("runner_id")) or b_start["runner_id"] <= 0:
                fail("turnover.b_started.runner_id must be a positive integer")
            elif a_runner_id and b_start["runner_id"] == a_runner_id:
                fail("turnover.b_started reused A's numeric runner_id")
            if not isinstance(b_start.get("runner_name"), str) or not b_start["runner_name"].strip():
                fail("turnover.b_started.runner_name must be non-empty")
            if not _eq_int(b_start, "create_count", 1) or not _eq_int(b_start, "start_count", 1):
                fail("turnover.b_started must record create_count==1 and start_count==1")
            if not _eq_int(b_start, "pool_a_runners", 0) or not _eq_int(b_start, "pool_b_runners", 1) or not _eq_int(b_start, "group_runners", 1):
                fail("turnover.b_started must show pool_a_runners==0, pool_b_runners==1, group_runners==1")
            b_started_at = _parse_ts(b_start.get("started_at"))
            if b_started_at is None:
                fail("turnover.b_started.started_at must be a valid RFC3339 timestamp")
            check_not_future("turnover.b_started.started_at", b_started_at)
            if a_released_at is not None and b_started_at is not None and b_started_at < a_released_at:
                fail("turnover.b_started.started_at precedes a_release.released_at (B started before A released)")

    # 5i. Controller/custodian receipts: each host's observations must be
    # bound to the original allocation AND to the actual writer placement
    # receipt, the writer atomic-release receipt, and the custodian terminal
    # receipt. Receipt digests presented without the matching turnover
    # identities (or vice versa) never qualify.
    receipts = evidence.get("controller_receipts")
    if not isinstance(receipts, dict):
        fail("missing controller_receipts object")
    else:
        for unknown in sorted(set(receipts.keys()) - {"host_a", "host_b"}):
            fail(f"unsupported controller_receipts entry: {unknown!r}")

        def _check_host_receipts(entry_key: str, host_label: str, active: dict) -> dict:
            entry = receipts.get(entry_key)
            if not isinstance(entry, dict):
                fail(f"missing controller_receipts.{entry_key}")
                return {}
            for field in ("allocation_sha256", "original_sha256", "request_key", "placement_receipt_sha256"):
                if not _is_hex64(entry.get(field)):
                    fail(f"controller_receipts.{entry_key}.{field} must be a 64-char lowercase hex digest")
            if active:
                if entry.get("allocation_sha256") != active.get("allocation_sha256"):
                    fail(f"controller_receipts.{entry_key}.allocation_sha256 does not match turnover {host_label} allocation")
                if entry.get("original_sha256") != active.get("original_sha256"):
                    fail(f"controller_receipts.{entry_key}.original_sha256 does not match turnover {host_label} original")
                if entry.get("request_key") != active.get("request_key"):
                    fail(f"controller_receipts.{entry_key}.request_key does not match turnover {host_label} request_key")
            else:
                fail(f"controller_receipts.{entry_key} has no matching turnover record")
            return entry

        entry_a = _check_host_receipts("host_a", "a_active", a_act_data)
        entry_b = _check_host_receipts("host_b", "b_started", b_start_data)
        if entry_a and entry_a.get("allocation_sha256") == (entry_b.get("allocation_sha256") if entry_b else None):
            fail("controller_receipts reused one allocation across both hosts")

        if entry_a:
            if not _is_hex64(entry_a.get("release_receipt_sha256")):
                fail("controller_receipts.host_a.release_receipt_sha256 must be a 64-char hex writer release receipt")
            if a_rel_data:
                if entry_a.get("release_id") != a_rel_data.get("release_id"):
                    fail("controller_receipts.host_a.release_id does not match turnover.a_release.release_id")
                if entry_a.get("released_original_sha256") != a_rel_data.get("original_sha256"):
                    fail("controller_receipts.host_a.released_original_sha256 does not match turnover.a_release.original_sha256")
                if entry_a.get("released_request_key") != a_rel_data.get("request_key"):
                    fail("controller_receipts.host_a.released_request_key does not match turnover.a_release.request_key")
            else:
                fail("controller_receipts.host_a release binding without turnover.a_release")
            for field in ("storage_terminal_record_sha256", "custodian_checkpoint_sha256", "storage_delete_claim"):
                if not _is_hex64(entry_a.get(field)):
                    fail(f"controller_receipts.host_a.{field} must be a 64-char lowercase hex digest")
            if not _is_uuid(entry_a.get("storage_delete_operation")):
                fail("controller_receipts.host_a.storage_delete_operation must be a UUID")
            if a_stor_data:
                if entry_a.get("storage_terminal_record_sha256") != a_stor_data.get("receipt_checkpoint_sha256"):
                    fail("controller_receipts.host_a.storage_terminal_record_sha256 does not match the custodian terminal receipt checkpoint")
                if entry_a.get("custodian_checkpoint_sha256") != a_stor_data.get("independent_custodian_checkpoint_sha256"):
                    fail("controller_receipts.host_a.custodian_checkpoint_sha256 does not match the independent custodian checkpoint")
                if entry_a.get("storage_delete_claim") != a_stor_data.get("delete_claim"):
                    fail("controller_receipts.host_a.storage_delete_claim does not match storage retirement delete_claim")
                if entry_a.get("storage_delete_operation") != a_stor_data.get("delete_operation"):
                    fail("controller_receipts.host_a.storage_delete_operation does not match storage retirement delete_operation")
            else:
                fail("controller_receipts.host_a storage binding without turnover.a_storage_retirement")

    # 6. Required failure-injection evidence (lost_ack + restart_restore) and any optional cases
    seen_scenario_origins: set[str] = set()
    fc = evidence.get("failure_cases")
    if not isinstance(fc, dict):
        fail("missing failure_cases object")
    else:
        for unknown in sorted(set(fc.keys()) - set(ALL_FAILURE_SCENARIOS)):
            fail(f"unsupported failure_cases scenario: {unknown!r}")

        # 6a. lost_ack (mandatory)
        la = fc.get("lost_ack")
        if not isinstance(la, dict):
            fail("missing mandatory failure_cases.lost_ack")
        else:
            _check_scenario_binding("lost_ack", la, a_act_data, b_start_data, seen_scenario_origins, fail)
            if not isinstance(la.get("injected_phase"), str) or not la["injected_phase"].strip():
                fail("failure_cases.lost_ack.injected_phase must be non-empty")
            ts = _parse_ts(la.get("observed_at"))
            if ts is None:
                fail("failure_cases.lost_ack.observed_at must be a valid RFC3339 timestamp")
            check_not_future("failure_cases.lost_ack.observed_at", ts)
            if not _is_hex64(la.get("original_sha256")) or not _is_hex64(la.get("allocation_sha256")):
                fail("failure_cases.lost_ack digests must be 64-char hex")
            if la.get("reconciled_via_readback") is not True:
                fail("failure_cases.lost_ack.reconciled_via_readback must be true")
            if la.get("same_operation_id_preserved") is not True:
                fail("failure_cases.lost_ack.same_operation_id_preserved must be true")
            if not _eq_int(la, "unauthorized_physical_writes", 0):
                fail("failure_cases.lost_ack.unauthorized_physical_writes must be 0")
            if not _eq_int(la, "false_releases", 0):
                fail("failure_cases.lost_ack.false_releases must be 0")
            if la.get("charge_preserved_while_ambiguous") is not True:
                fail("failure_cases.lost_ack.charge_preserved_while_ambiguous must be true")
            if not _is_strict_int(la.get("final_release_count")) or la["final_release_count"] not in (0, 1):
                fail("failure_cases.lost_ack.final_release_count must be 0 or 1")

        # 6b. restart_restore (mandatory)
        rr = fc.get("restart_restore")
        if not isinstance(rr, dict):
            fail("missing mandatory failure_cases.restart_restore")
        else:
            _check_scenario_binding("restart_restore", rr, a_act_data, b_start_data, seen_scenario_origins, fail)
            ts = _parse_ts(rr.get("observed_at"))
            if ts is None:
                fail("failure_cases.restart_restore.observed_at must be a valid RFC3339 timestamp")
            check_not_future("failure_cases.restart_restore.observed_at", ts)
            if not _is_hex64(rr.get("original_sha256")) or not _is_hex64(rr.get("allocation_sha256")):
                fail("failure_cases.restart_restore digests must be 64-char hex")
            stale_ep = rr.get("restored_stale_writer_epoch")
            curr_ep = rr.get("current_fence_epoch")
            if not _is_strict_int(stale_ep) or stale_ep < 1 or not _is_strict_int(curr_ep) or curr_ep <= stale_ep:
                fail("failure_cases.restart_restore must prove current_fence_epoch > restored_stale_writer_epoch >= 1")
            if rr.get("rollback_rejected") is not True:
                fail("failure_cases.restart_restore.rollback_rejected must be true")
            if rr.get("second_physical_attempt_blocked") is not True:
                fail("failure_cases.restart_restore.second_physical_attempt_blocked must be true")
            if not _eq_int(rr, "unauthorized_physical_writes", 0):
                fail("failure_cases.restart_restore.unauthorized_physical_writes must be 0")
            if not _eq_int(rr, "false_releases", 0):
                fail("failure_cases.restart_restore.false_releases must be 0")
            if rr.get("charge_preserved_while_ambiguous") is not True:
                fail("failure_cases.restart_restore.charge_preserved_while_ambiguous must be true")
            if not _is_strict_int(rr.get("final_release_count")) or rr["final_release_count"] not in (0, 1):
                fail("failure_cases.restart_restore.final_release_count must be 0 or 1")

        # 6c. Any optional failure cases included must also prove strict invariants
        for opt_name in OPTIONAL_FAILURE_SCENARIOS:
            if opt_name not in fc:
                continue
            item = fc[opt_name]
            if not isinstance(item, dict):
                fail(f"failure_cases.{opt_name} must be an object")
                continue
            ts = _parse_ts(item.get("observed_at"))
            if ts is None:
                fail(f"failure_cases.{opt_name}.observed_at must be a valid RFC3339 timestamp")
            check_not_future(f"failure_cases.{opt_name}.observed_at", ts)
            if not _eq_int(item, "unauthorized_physical_writes", 0):
                fail(f"failure_cases.{opt_name}.unauthorized_physical_writes must be 0")
            if not _eq_int(item, "false_releases", 0):
                fail(f"failure_cases.{opt_name}.false_releases must be 0")
            if item.get("charge_preserved") is not True:
                fail(f"failure_cases.{opt_name}.charge_preserved must be true")
            if item.get("passed") is not True:
                fail(f"failure_cases.{opt_name}.passed must be true")

    passed = len(failures) == 0
    report = {
        "evidence_class": EVIDENCE_VERIFICATION,
        "observed_evidence_class": obs_class,
        "result": "passed" if passed else "failed",
        "executed": executed,
        "passed": passed,
        "failures": failures,
        "manifest_consistency": "verified" if passed else "failed",
        "evidence_assessment": {
            "manifest_and_revision_binding": "verified" if passed else "failed",
            "binary_measurement_authentication": "independent_verification_required",
            "signed_receipt_authentication": "independent_verification_required",
            "github_job_evidence_authentication": "independent_verification_required",
        },
        "verified_at": verified_at.isoformat(),
    }
    return (0 if passed else 1), report


def main(argv: list[str] | None = None, runner: Runner = default_runner) -> int:
    parser = argparse.ArgumentParser(description="Guarded Incus dir disposable installed acceptance entry point")
    parser.add_argument("--manifest", required=True, help="Path to two-host, two-repo cap-1 acceptance manifest JSON")
    parser.add_argument(
        "--mode",
        choices=("preflight", "init-outcome-template", "verify-outcome"),
        default="preflight",
        help="Read-only preflight readiness, generate observed-outcome template, or strictly verify observed runtime evidence",
    )
    parser.add_argument("--evidence", help="Path to observed-outcome JSON (required for --mode verify-outcome)")
    parser.add_argument(
        "--max-readiness-age-seconds",
        type=int,
        default=DEFAULT_MAX_READINESS_AGE_SECONDS,
        help="Maximum allowed age in seconds between readiness_record and baseline.observed_at",
    )
    parser.add_argument("--readiness", help="Embed the exact ready preflight in an unfilled template")
    parser.add_argument("--output", help="Optional path to write canonical JSON output")
    args = parser.parse_args(argv)

    if args.readiness and args.mode != "init-outcome-template":
        parser.error("--readiness requires --mode init-outcome-template")
    manifest = load_manifest(args.manifest)
    if args.mode == "preflight":
        report = run_preflight(manifest, runner)
        rc = 0 if report["result"] == "ready" else 1
    elif args.mode == "init-outcome-template":
        report = build_outcome_template(manifest)
        if args.readiness:
            record = read_record(args.readiness)
            if (record.get("topology") != report["topology"]
                    or record.get("evidence_class") != EVIDENCE_READINESS
                    or record.get("result") != "ready" or record.get("ready") is not True
                    or record.get("hold_reasons") != [] or record.get("executed") is not False
                    or record.get("passed") is not False):
                parser.error("expected a ready preflight for the same topology")
            report["readiness_record"] = record
        rc = 0
    else:
        if not args.evidence:
            parser.error("--evidence is required for --mode verify-outcome")
        raw = read_record(args.evidence)
        rc, report = verify_observed_outcome(
            manifest,
            raw,
            max_readiness_age_seconds=args.max_readiness_age_seconds,
        )

    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                       "w", encoding="utf-8") as output:
            output.write(encoded)
            output.flush()
            os.fsync(output.fileno())
    sys.stdout.write(encoded)
    return rc


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, RecursionError, OSError):
        sys.exit("Blocked. Check the input JSON, file permissions and a fresh output path. Preserve any partial output.")

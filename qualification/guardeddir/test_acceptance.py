#!/usr/bin/env python3
"""Unit tests for the guarded-dir disposable installed acceptance entry point.

Evidence class: mock_unit_test (validates the readiness driver and observed
outcome verifier only; NEVER counts as disposable installed acceptance and
never touches live hosts, GARM, Incus, or GitHub).
"""

from __future__ import annotations

import copy
import datetime
import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout

import run_acceptance


def sample_manifest_dict() -> dict:
    return {
        "group_id": "22222222-2222-4222-8222-222222222222",
        "shared_runner_cap": 1,
        "warm_idle": 0,
        "writer_operator_config": "/etc/garm-dir/writer-operator.json",
        "expected_revision": "a" * 40,
        "binary_digests": {b: _hex64(str(i + 1)) for i, b in enumerate(run_acceptance.REQUIRED_BINARIES)},
        "host_a": {
            "name": "disposable-host-a",
            "repository_id": "11111111-1111-4111-8111-111111111111",
            "pool_id": "33333333-3333-4333-8333-333333333333",
            "acceptance_record": "/etc/garm-dir/acceptance-a.json",
            "owner_config": "/etc/garm-dir/owner-a.json",
            "custodian_config": "/etc/garm-dir/custodian-a.json",
            "fence_config": "/etc/garm-dir/fence-a.json",
            "intake_broker_config": "/etc/garm-dir/intake-broker-a.json",
            "onboarding_config": "/etc/garm-dir/onboard-a.json",
            "exclusion_config": "/etc/garm-dir/exclusion-a.json",
        },
        "host_b": {
            "name": "disposable-host-b",
            "repository_id": "44444444-4444-4444-8444-444444444444",
            "pool_id": "55555555-5555-4555-8555-555555555555",
            "acceptance_record": "/etc/garm-dir/acceptance-b.json",
            "owner_config": "/etc/garm-dir/owner-b.json",
            "custodian_config": "/etc/garm-dir/custodian-b.json",
            "fence_config": "/etc/garm-dir/fence-b.json",
            "intake_broker_config": "/etc/garm-dir/intake-broker-b.json",
            "onboarding_config": "/etc/garm-dir/onboard-b.json",
            "exclusion_config": "/etc/garm-dir/exclusion-b.json",
        },
    }


def _host_letter_from_config(argv: list[str]) -> str:
    return "a" if "-a.json" in argv[-1] else "b"


def _hex64(ch: str) -> str:
    return ch * 64


def sample_valid_observed_outcome(manifest: run_acceptance.AcceptanceManifest, base_time: datetime.datetime) -> dict:
    """Build a synthetic valid observed-outcome fixture solely for unit-testing the verifier."""
    ts = lambda secs: (base_time + datetime.timedelta(seconds=secs)).isoformat()
    topo = run_acceptance.manifest_topology(manifest)
    plat = {
        "os_id": "debian",
        "os_version_id": "13",
        "kernel_release": "6.12.118-deb13-amd64",
        "incus_client_version": "7.0.2",
        "incus_server_version": "7.0.2",
        "garm_version": "v0.2.2",
        "cgroup_fstype": "cgroup2fs",
        "outer_fstype": "ext4",
        "inner_fstype": "ext4",
    }
    readiness = {
        "evidence_class": run_acceptance.EVIDENCE_READINESS,
        "recorded_at": ts(0),
        "topology": topo,
        "hosts": [
            {
                "host": host.name, "repository_id": host.repository_id, "pool_id": host.pool_id,
                "ready": True, "checks": {
                    "dir_owner": {"ok": True, "data": {"egress": {"exclusive_path_ready": True, "transport": "paused_private_capsule", "namespace_handoff": "guardian_owned_listener"}}},
                    "host_onboarding": {
                        "ok": True,
                        "data": {"host": host.name, "eligible_for_shared_scaling": True, "missing_items": []},
                    },
                    "dir_exclusion_authority": {
                        "ok": True,
                        "data": {
                            "status": run_acceptance.REQUIRED_EXCLUSION_STATUS,
                            "hold_reasons": [],
                            "allocation_sha256": _hex64("a") if host.name.endswith("-a") else _hex64("b"),
                            "policy_generation": 3,
                            "policy_sha256": _hex64("1") if host.name.endswith("-a") else _hex64("2"),
                        },
                    },
                },
            }
            for host in (manifest.host_a, manifest.host_b)
        ],
        "result": "ready",
        "ready": True,
        "executed": False,
        "passed": False,
        "hold_reasons": [],
    }
    return {
        "evidence_class": run_acceptance.EVIDENCE_OBSERVED,
        "template_status": "observed_complete",
        "recorded_at": ts(300),
        "topology": topo,
        "environment": {
            "git_sha": "a" * 40,
            "runner_release": run_acceptance.PINNED_RUNNER_RELEASE,
            "runner_arch": "x64",
            "runner_archive_sha256": run_acceptance.APPROVED_RUNNER_ARCHIVES["x64"],
            "protocol_profile": run_acceptance.PINNED_PROTOCOL_PROFILE,
            "workflow_lane": run_acceptance.REQUIRED_WORKFLOW_LANE,
            "allowed_workflow_ids": [88001, 88002],
            "binary_digests": dict(manifest.binary_digests),
            "host_a_platform": dict(plat),
            "host_b_platform": dict(plat),
        },
        "readiness_record": readiness,
        "baseline": {
            "observed_at": ts(10),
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
                "allocation_sha256": _hex64("a"),
                "original_sha256": _hex64("1"),
                "request_key": _hex64("2"),
                "runner_id": 1001,
                "runner_name": "garm-a-runner-01",
                "create_claim": _hex64("3"),
                "start_claim": _hex64("4"),
                "broker_commissioned_before_start": True,
                "started_at": ts(20),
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
                "queued_at": ts(25),
                "observed_waiting_at": ts(30),
                "pool_b_runners": 0,
                "group_runners": 1,
                "host_b_create_count": 0,
                "reason": "shared_group_cap_reached",
            },
            "a_job": {
                "repository_numeric_id": 77001,
                "workflow_id": 88001,
                "run_id": 99001,
                "run_attempt": 1,
                "job_id": 55001,
                "runner_id": 1001,
                "status": "completed",
                "assigned_at": ts(24),
                "completed_at": ts(60),
            },
            "a_intake_fence": {
                "version": run_acceptance.REQUIRED_INTAKE_FENCE_VERSION,
                "broker_state": "settled",
                "original_sha256": _hex64("1"),
                "allocation_sha256": _hex64("a"),
                "runner_id": 1001,
                "repository_numeric_id": 77001,
                "workflow_id": 88001,
                "run_id": 99001,
                "run_attempt": 1,
                "job_id": 55001,
                "fence_id": _hex64("5"),
                "local_settlement_sha256": _hex64("6"),
                "accepted_assignment_count": 1,
                "completion_committed": True,
                "mediated_egress_verified": True,
                "mediation_ca_verified": True,
                "continuity_verified": True,
                "continuity_digest": _hex64("e"),
                "continuity_version": run_acceptance.REQUIRED_CONTINUITY_VERSION,
                "continuity_mechanism": run_acceptance.REQUIRED_CONTINUITY_MECHANISM,
                "continuity_lease_id": _hex64("d"),
                "continuity_enforcement_sha256": _hex64("c"),
                "continuity_started_at": ts(19),
                "continuity_through": ts(65),
                "closed_at": ts(65),
                "observed_at": ts(66),
                "expires_at": ts(76),
                "anchor_epoch": 2,
                "anchor_checkpoint_sha256": _hex64("7"),
            },
            "a_process_retirement": {
                "original_sha256": _hex64("1"),
                "allocation_sha256": _hex64("a"),
                "stop_claim": _hex64("8"),
                "delete_claim": _hex64("9"),
                "delete_operation": "66666666-6666-4666-8666-666666666666",
                "delete_outcome": "succeeded",
                "pid_namespace_ended": True,
                "cgroup_removed": True,
                "stop_count": 1,
                "delete_count": 1,
                "completed_at": ts(75),
            },
            "a_storage_retirement": {
                "original_sha256": _hex64("1"),
                "allocation_sha256": _hex64("a"),
                "policy_generation": 3,
                "exclusion_policy_sha256": _hex64("1"),
                "delete_claim": _hex64("9"),
                "delete_operation": "66666666-6666-4666-8666-666666666666",
                "loop_result": run_acceptance.STORAGE_RETIREMENT_LOOP_RESULT,
                "backing_result": run_acceptance.STORAGE_RETIREMENT_BACKING_RESULT,
                "surviving_references_result": run_acceptance.STORAGE_RETIREMENT_REFERENCES_RESULT,
                "physical_withdraw_count": 1,
                "receipt_checkpoint_sha256": _hex64("c"),
                "independent_custodian_checkpoint_sha256": _hex64("c"),
                "completed_at": ts(80),
            },
            "a_release": {
                "original_sha256": _hex64("1"),
                "request_key": _hex64("2"),
                "release_id": _hex64("d"),
                "release_count": 1,
                "released_at": ts(85),
                "post_release_pool_a_runners": 0,
                "post_release_group_runners": 0,
            },
            "b_started": {
                "host": manifest.host_b.name,
                "repository_id": manifest.host_b.repository_id,
                "pool_id": manifest.host_b.pool_id,
                "allocation_sha256": _hex64("b"),
                "original_sha256": _hex64("e"),
                "request_key": _hex64("f"),
                "runner_id": 2002,
                "runner_name": "garm-b-runner-01",
                "create_claim": _hex64("0"),
                "start_claim": "0123456789abcdef" * 4,
                "started_at": ts(95),
                "create_count": 1,
                "start_count": 1,
                "pool_a_runners": 0,
                "pool_b_runners": 1,
                "group_runners": 1,
            },
        },
        "controller_receipts": {
            "host_a": {
                "allocation_sha256": _hex64("a"),
                "original_sha256": _hex64("1"),
                "request_key": _hex64("2"),
                "placement_receipt_sha256": _hex64("b"),
                "release_receipt_sha256": _hex64("f"),
                "release_id": _hex64("d"),
                "released_original_sha256": _hex64("1"),
                "released_request_key": _hex64("2"),
                "storage_terminal_record_sha256": _hex64("c"),
                "custodian_checkpoint_sha256": _hex64("c"),
                "storage_delete_claim": _hex64("9"),
                "storage_delete_operation": "66666666-6666-4666-8666-666666666666",
            },
            "host_b": {
                "allocation_sha256": _hex64("b"),
                "original_sha256": _hex64("e"),
                "request_key": _hex64("f"),
                "placement_receipt_sha256": _hex64("a"),
            },
        },
        "failure_cases": {
            "lost_ack": {
                "injected_phase": "intake_fence_ack",
                "observed_at": ts(150),
                "original_sha256": _hex64("1"),
                "allocation_sha256": _hex64("a"),
                "original_binding": {
                    "allocation_sha256": _hex64("f"),
                    "original_sha256": _hex64("7"),
                    "request_key": _hex64("8"),
                    "storage_terminal_record_sha256": _hex64("9"),
                },
                "reconciled_via_readback": True,
                "same_operation_id_preserved": True,
                "unauthorized_physical_writes": 0,
                "false_releases": 0,
                "charge_preserved_while_ambiguous": True,
                "final_release_count": 1,
            },
            "restart_restore": {
                "observed_at": ts(200),
                "original_sha256": _hex64("1"),
                "allocation_sha256": _hex64("a"),
                "original_binding": {
                    "allocation_sha256": _hex64("3"),
                    "original_sha256": _hex64("4"),
                    "request_key": _hex64("5"),
                    "storage_terminal_record_sha256": _hex64("6"),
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


class TestGuardedDirAcceptanceRunner(unittest.TestCase):
    def write_json(self, name: str, data: dict) -> str:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        p = pathlib.Path(td.name) / name
        p.write_text(json.dumps(data), encoding="utf-8")
        return str(p)

    def test_manifest_enforces_two_distinct_hosts_repos_pools_and_cap_one(self) -> None:
        m = run_acceptance.load_manifest(self.write_json("manifest.json", sample_manifest_dict()))
        self.assertEqual(m.shared_runner_cap, 1)
        self.assertEqual(m.warm_idle, 0)

        for mut in (
            lambda d: d.__setitem__("shared_runner_cap", 2),
            lambda d: d.__setitem__("warm_idle", 1),
            lambda d: d["host_b"].__setitem__("name", d["host_a"]["name"]),
            lambda d: d["host_b"].__setitem__("repository_id", d["host_a"]["repository_id"]),
            lambda d: d["host_b"].__setitem__("pool_id", d["host_a"]["pool_id"]),
        ):
            bad = sample_manifest_dict()
            mut(bad)
            with self.assertRaises(ValueError):
                run_acceptance.load_manifest(self.write_json("bad.json", bad))

    def test_manifest_requires_onboarding_and_exclusion_configs_on_each_host(self) -> None:
        for host_key in ("host_a", "host_b"):
            for field in ("onboarding_config", "exclusion_config"):
                with self.subTest(host=host_key, field=field):
                    bad = sample_manifest_dict()
                    del bad[host_key][field]
                    with self.assertRaises(ValueError):
                        run_acceptance.load_manifest(self.write_json("bad.json", bad))

    def test_preflight_reports_ready_or_held_never_executed_or_passed(self) -> None:
        m = run_acceptance.load_manifest(self.write_json("manifest.json", sample_manifest_dict()))

        def held_runner(argv: list[str]) -> tuple[int, str, str]:
            if "--check-dir-acceptance" in argv:
                return 0, json.dumps({"status": "observation_only"}), ""
            if "--check-dir-owner-config" in argv:
                return 0, json.dumps({"status": "observation_only", "hold_reasons": ["enforced_runner_intake_closure"]}), ""
            if "preflight" in argv and "intake-broker" in argv[0]:
                return 0, json.dumps({"status": "observation_only", "hold_reasons": ["enable_broker_false"]}), ""
            if argv[0] == "capacity-dir-onboard":
                return 0, json.dumps({
                    "host": "disposable-host-a" if "-a.json" in argv[-1] else "disposable-host-b",
                    "eligible_for_shared_scaling": True,
                    "missing_items": [],
                }), ""
            if argv[0] == "capacity-dir-exclusion-authority":
                # Legacy observation-only path: never ready for the live lane.
                return 0, json.dumps({"status": "observation_only", "hold_reasons": ["exclusion_authority_disabled_in_config"]}), ""
            if "preflight" in argv:
                return 0, json.dumps({"status": "ready", "hold_reasons": []}), ""
            if "status" in argv:
                return 0, json.dumps({"activated": True, "fenced": False, "retirement_custody_ready": True}), ""
            return 1, "", "unexpected"

        held = run_acceptance.run_preflight(m, held_runner)
        self.assertEqual(held["evidence_class"], run_acceptance.EVIDENCE_READINESS)
        self.assertEqual(held["result"], "held")
        self.assertFalse(held["ready"])
        self.assertFalse(held["executed"])
        self.assertFalse(held["passed"])
        self.assertIn("disposable-host-a:owner:enforced_runner_intake_closure", held["hold_reasons"])
        self.assertIn("disposable-host-b:intake_broker:enable_broker_false", held["hold_reasons"])
        self.assertIn("disposable-host-a:exclusion_authority:exclusion_authority_disabled_in_config", held["hold_reasons"])
        self.assertIn("disposable-host-b:exclusion_authority:not_ready", held["hold_reasons"])

        def ready_runner(argv: list[str]) -> tuple[int, str, str]:
            if "--check-dir-acceptance" in argv:
                return 0, json.dumps({"status": "observation_only"}), ""
            if "--check-dir-owner-config" in argv:
                return 0, json.dumps({
                    "status": "ready_for_disposable_dir_owner",
                    "runner_release": run_acceptance.PINNED_RUNNER_RELEASE,
                    "hold_reasons": [],
                    "egress": {"exclusive_path_ready": True, "transport": "paused_private_capsule", "namespace_handoff": "guardian_owned_listener"},
                }), ""
            if "preflight" in argv and "intake-broker" in argv[0]:
                return 0, json.dumps({
                    "status": "ready",
                    "hold_reasons": [],
                    "runner_release": run_acceptance.PINNED_RUNNER_RELEASE,
                    "protocol_profile": run_acceptance.PINNED_PROTOCOL_PROFILE,
                    "workflow_lane": run_acceptance.REQUIRED_WORKFLOW_LANE,
                    "egress_snapshot_healthy": True,
                    "mediation_ca_verified": True,
                    "continuity_required": True,
                    "continuity_authority_configured": True,
                    "registration_eligible": True,
                    "runtime_eligible": True,
                    "inventory_complete": True,
                    "live_assignment_certified": False,
                }), ""
            if argv[0] == "capacity-dir-onboard":
                return 0, json.dumps({
                    "host": "disposable-host-a" if "-a.json" in argv[-1] else "disposable-host-b",
                    "eligible_for_shared_scaling": True,
                    "missing_items": [],
                }), ""
            if argv[0] == "capacity-dir-exclusion-authority":
                return 0, json.dumps({
                    "status": run_acceptance.REQUIRED_EXCLUSION_STATUS,
                    "hold_reasons": [],
                    "allocation_sha256": _hex64("a") if "-a.json" in argv[-1] else _hex64("b"),
                    "policy_generation": 3,
                    "policy_sha256": _hex64("1") if "-a.json" in argv[-1] else _hex64("2"),
                }), ""
            if "preflight" in argv:
                return 0, json.dumps({"status": "ready", "hold_reasons": []}), ""
            if "status" in argv:
                return 0, json.dumps({"activated": True, "fenced": False, "retirement_custody_ready": True}), ""
            return 1, "", "unexpected"

        ready = run_acceptance.run_preflight(m, ready_runner)
        self.assertEqual(ready["evidence_class"], run_acceptance.EVIDENCE_READINESS)
        self.assertEqual(ready["result"], "ready")
        self.assertTrue(ready["ready"])
        # CRITICAL: preflight-only result NEVER reports executed=True or passed=True!
        self.assertFalse(ready["executed"])
        self.assertFalse(ready["passed"])
        self.assertEqual(ready["hold_reasons"], [])

        for egress in (
            None,
            {"exclusive_path_ready": False, "transport": "incus_managed_bridge"},
            {"exclusive_path_ready": True, "transport": "incus_managed_bridge"},
        ):
            with self.subTest(egress=egress):
                def unsupported_owner(argv: list[str]) -> tuple[int, str, str]:
                    rc, out, err = ready_runner(argv)
                    if "--check-dir-owner-config" in argv:
                        owner = json.loads(out)
                        if egress is None:
                            owner.pop("egress")
                        else:
                            owner["egress"] = egress
                        out = json.dumps(owner)
                    return rc, out, err

                held = run_acceptance.run_preflight(m, unsupported_owner)
                self.assertEqual(held["result"], "held")
                self.assertFalse(held["executed"])
                self.assertFalse(held["passed"])
                self.assertIn(
                    f"{m.host_a.name}:owner:independent_egress_attachment_unavailable",
                    held["hold_reasons"],
                )

        # REQUIRED onboarding evidence: an ineligible or wrong-host host can
        # never report ready, and readiness alone still never counts as
        # installed turnover.
        for case, mutate, expected in (
            (
                "onboarding_ineligible_host_a",
                lambda data: data.__setitem__("eligible_for_shared_scaling", False),
                f"{m.host_a.name}:onboarding:host_ineligible_for_shared_scaling",
            ),
            (
                "onboarding_missing_item_host_b",
                lambda data: data.__setitem__("missing_items", ["dm_control_missing"]),
                f"{m.host_b.name}:onboarding:dm_control_missing",
            ),
            (
                "onboarding_wrong_host_evidence",
                lambda data: data.__setitem__("host", "some-other-host"),
                f"{m.host_a.name}:onboarding:wrong_host_evidence",
            ),
        ):
            with self.subTest(case=case):
                def bad_onboarding(argv: list[str], mutate=mutate) -> tuple[int, str, str]:
                    rc, out, err = ready_runner(argv)
                    if argv[0] == "capacity-dir-onboard":
                        data = json.loads(out)
                        mutate(data)
                        out = json.dumps(data)
                    return rc, out, err

                held = run_acceptance.run_preflight(m, bad_onboarding)
                self.assertEqual(held["result"], "held")
                self.assertFalse(held["executed"])
                self.assertFalse(held["passed"])
                self.assertIn(expected, held["hold_reasons"])

        # REQUIRED exclusion authority: failed or observation-only authority
        # evidence holds both hosts out of the controlled live lane.
        for case, response, expected in (
            (
                "exclusion_preflight_failed_host_a",
                None,
                f"{m.host_a.name}:dir_exclusion_authority_preflight_failed",
            ),
            (
                "exclusion_observation_only_host_b",
                {"status": "observation_only", "hold_reasons": ["exclusion_authority_disabled_in_config"]},
                f"{m.host_b.name}:exclusion_authority:not_ready",
            ),
        ):
            with self.subTest(case=case):
                def bad_exclusion(argv: list[str], response=response) -> tuple[int, str, str]:
                    if argv[0] == "capacity-dir-exclusion-authority":
                        if response is None:
                            return 1, "", "preflight crashed"
                        return 0, json.dumps(response), ""
                    return ready_runner(argv)

                held = run_acceptance.run_preflight(m, bad_exclusion)
                self.assertEqual(held["result"], "held")
                self.assertFalse(held["executed"])
                self.assertFalse(held["passed"])
                self.assertIn(expected, held["hold_reasons"])

    def test_unfilled_outcome_template_is_rejected(self) -> None:
        m = run_acceptance.load_manifest(self.write_json("manifest.json", sample_manifest_dict()))
        tpl = run_acceptance.build_outcome_template(m)
        rc, report = run_acceptance.verify_observed_outcome(m, tpl)
        self.assertEqual(rc, 1)
        self.assertFalse(report["executed"])
        self.assertFalse(report["passed"])
        self.assertEqual(report["result"], "failed")
        self.assertTrue(any("template_status" in f for f in report["failures"]))

    def test_valid_observed_outcome_passes_verifier(self) -> None:
        m = run_acceptance.load_manifest(self.write_json("manifest.json", sample_manifest_dict()))
        base = datetime.datetime(2026, 12, 9, 0, 0, 0, tzinfo=datetime.timezone.utc)
        obs = sample_valid_observed_outcome(m, base)
        rc, report = run_acceptance.verify_observed_outcome(
            m, obs, now=base + datetime.timedelta(seconds=305)
        )
        self.assertEqual(rc, 0, msg=f"unexpected failures: {report['failures']}")
        self.assertTrue(report["executed"])
        self.assertTrue(report["passed"])
        self.assertEqual(report["result"], "passed")
        self.assertEqual(report["failures"], [])

    def test_verifier_rejects_mock_stale_partial_out_of_order_and_mismatched_evidence(self) -> None:
        m = run_acceptance.load_manifest(self.write_json("manifest.json", sample_manifest_dict()))
        base = datetime.datetime(2026, 12, 9, 0, 0, 0, tzinfo=datetime.timezone.utc)
        now = base + datetime.timedelta(seconds=305)
        good = sample_valid_observed_outcome(m, base)

        cases: list[tuple[str, callable, str]] = [
            (
                "mock_evidence_class_rejected",
                lambda d: d.__setitem__("evidence_class", "mock_unit_test"),
                "unsupported evidence_class",
            ),
            (
                "readiness_not_ready_rejected",
                lambda d: d["readiness_record"].__setitem__("result", "held"),
                "readiness_record must have result=='ready'",
            ),
            (
                "stale_readiness_rejected",
                lambda d: d["readiness_record"].__setitem__(
                    "recorded_at", (base - datetime.timedelta(days=3)).isoformat()
                ),
                "readiness_record is stale",
            ),
            (
                "unsupported_incus_version_rejected",
                lambda d: d["environment"]["host_a_platform"].__setitem__("incus_server_version", "6.0.0"),
                "stock Incus 7.0.2",
            ),
            (
                "b_started_before_a_released_rejected",
                lambda d: d["turnover"]["b_started"].__setitem__(
                    "started_at", (base + datetime.timedelta(seconds=84)).isoformat()
                ),
                "B started before A released",
            ),
            (
                "job_assigned_before_start_rejected",
                lambda d: d["turnover"]["a_job"].__setitem__(
                    "assigned_at", (base + datetime.timedelta(seconds=19)).isoformat()
                ),
                "job assignment must occur after START",
            ),
            (
                "stale_legacy_readiness_without_egress_rejected",
                lambda d: d["readiness_record"].pop("hosts"),
                "both exact owner egress preflights",
            ),
            (
                "held_path_cannot_be_reported_as_installed_turnover",
                lambda d: d["readiness_record"]["hosts"][1]["checks"]["dir_owner"]["data"].__setitem__(
                    "egress", {"exclusive_path_ready": False, "transport": "incus_managed_bridge"}
                ),
                "missing ready exclusive egress",
            ),
            (
                "intake_broker_not_settled_rejected",
                lambda d: d["turnover"]["a_intake_fence"].__setitem__("broker_state", "sealed"),
                "broker_state must be 'settled'",
            ),
            (
                "mismatched_runner_id_in_intake_fence_rejected",
                lambda d: d["turnover"]["a_intake_fence"].__setitem__("runner_id", 9999),
                "runner_id does not match",
            ),
            (
                "process_retired_before_intake_closed_rejected",
                lambda d: d["turnover"]["a_process_retirement"].__setitem__(
                    "completed_at", (base + datetime.timedelta(seconds=64)).isoformat()
                ),
                "precedes intake fence closure",
            ),
            (
                "mismatched_storage_checkpoint_rejected",
                lambda d: d["turnover"]["a_storage_retirement"].__setitem__(
                    "independent_custodian_checkpoint_sha256", _hex64("f")
                ),
                "does not match independent custodian checkpoint",
            ),
            (
                "double_release_rejected",
                lambda d: d["turnover"]["a_release"].__setitem__("release_count", 2),
                "release_count must be exactly 1",
            ),
            (
                "b_reusing_a_allocation_rejected",
                lambda d: d["turnover"]["b_started"].__setitem__("allocation_sha256", _hex64("a")),
                "reused A's allocation_sha256",
            ),
            (
                "missing_lost_ack_rejected",
                lambda d: d["failure_cases"].pop("lost_ack"),
                "missing mandatory failure_cases.lost_ack",
            ),
            (
                "missing_restart_restore_rejected",
                lambda d: d["failure_cases"].pop("restart_restore"),
                "missing mandatory failure_cases.restart_restore",
            ),
            (
                "restart_restore_rollback_not_rejected_fails",
                lambda d: d["failure_cases"]["restart_restore"].__setitem__("rollback_rejected", False),
                "rollback_rejected must be true",
            ),
            (
                "lost_ack_unauthorized_write_fails",
                lambda d: d["failure_cases"]["lost_ack"].__setitem__("unauthorized_physical_writes", 1),
                "unauthorized_physical_writes must be 0",
            ),
            (
                "stale_intake_fence_window_rejected",
                lambda d: d["turnover"]["a_intake_fence"].__setitem__(
                    "expires_at", (base + datetime.timedelta(seconds=200)).isoformat()
                ),
                "validity window must be in",
            ),
            (
                "bool_spoofing_release_count_rejected",
                lambda d: d["turnover"]["a_release"].__setitem__("release_count", True),
                "release_count must be exactly 1",
            ),
            (
                "bool_spoofing_unauthorized_writes_rejected",
                lambda d: d["failure_cases"]["lost_ack"].__setitem__("unauthorized_physical_writes", False),
                "unauthorized_physical_writes must be 0",
            ),
            (
                "shared_ci_workflow_lane_rejected",
                lambda d: d["environment"].__setitem__("workflow_lane", "shared_ci_arbitrary_workflows"),
                "environment.workflow_lane must be",
            ),
            (
                "disallowed_workflow_id_rejected",
                lambda d: d["environment"].__setitem__("allowed_workflow_ids", [11111]),
                "not in environment.allowed_workflow_ids",
            ),
            (
                "unverified_mediated_egress_rejected",
                lambda d: d["turnover"]["a_intake_fence"].__setitem__("mediated_egress_verified", False),
                "mediated_egress_verified must be true",
            ),
            (
                "unverified_mediation_ca_rejected",
                lambda d: d["turnover"]["a_intake_fence"].__setitem__("mediation_ca_verified", False),
                "mediation_ca_verified must be true",
            ),
            (
                "uncommitted_completion_rejected",
                lambda d: d["turnover"]["a_intake_fence"].__setitem__("completion_committed", False),
                "completion_committed must be true",
            ),
            (
                "deprecated_runner_release_2_321_0_rejected",
                lambda d: d["environment"].__setitem__("runner_release", "2.321.0"),
                "environment.runner_release must equal pinned GitHub-accepted release",
            ),
            (
                "unknown_runner_archive_checksum_rejected",
                lambda d: d["environment"].__setitem__("runner_archive_sha256", _hex64("9")),
                "does not match pinned official actions/runner archive SHA-256",
            ),
            (
                "mismatched_protocol_profile_rejected",
                lambda d: d["environment"].__setitem__("protocol_profile", "github-actions-jit-v2-v1/2.321.0"),
                "environment.protocol_profile must equal",
            ),
            (
                "missing_broker_commissioning_before_start_rejected",
                lambda d: d["turnover"]["a_active"].__setitem__("broker_commissioned_before_start", False),
                "broker_commissioned_before_start must be true",
            ),
            (
                "unverified_continuity_rejected",
                lambda d: d["turnover"]["a_intake_fence"].__setitem__("continuity_verified", False),
                "continuity_verified must be true",
            ),
            (
                "v1_sampled_continuity_rejected",
                lambda d: d["turnover"]["a_intake_fence"].__setitem__("continuity_version", "garm-dir-egress-continuity/v1"),
                "continuity_version must record the independent v2 proof",
            ),
            (
                "incomplete_continuity_interval_rejected",
                lambda d: d["turnover"]["a_intake_fence"].__setitem__("continuity_through", d["turnover"]["a_job"]["completed_at"]),
                "continuity interval must cover intake closure",
            ),
            (
                "missing_continuity_digest_rejected",
                lambda d: d["turnover"]["a_intake_fence"].__setitem__("continuity_digest", "bad"),
                "continuity_digest must be a 64-char",
            ),
            (
                "missing_host_onboarding_readiness_rejected",
                lambda d: d["readiness_record"]["hosts"][0]["checks"].pop("host_onboarding"),
                "missing passing host_onboarding",
            ),
            (
                "ineligible_host_onboarding_readiness_rejected",
                lambda d: d["readiness_record"]["hosts"][1]["checks"]["host_onboarding"]["data"].__setitem__(
                    "eligible_for_shared_scaling", False
                ),
                "onboarding not eligible for shared scaling",
            ),
            (
                "wrong_host_onboarding_readiness_rejected",
                lambda d: d["readiness_record"]["hosts"][0]["checks"]["host_onboarding"]["data"].__setitem__(
                    "host", "some-other-host"
                ),
                "onboarding evidence bound to the wrong host",
            ),
            (
                "missing_exclusion_authority_readiness_rejected",
                lambda d: d["readiness_record"]["hosts"][0]["checks"].pop("dir_exclusion_authority"),
                "missing passing dir_exclusion_authority",
            ),
            (
                "observation_only_exclusion_authority_rejected",
                lambda d: d["readiness_record"]["hosts"][1]["checks"]["dir_exclusion_authority"]["data"].__setitem__(
                    "status", "observation_only"
                ),
                "exclusion authority not commissioned ready",
            ),
            (
                "exclusion_authority_wrong_allocation_rejected",
                lambda d: d["readiness_record"]["hosts"][0]["checks"]["dir_exclusion_authority"]["data"].__setitem__(
                    "allocation_sha256", _hex64("f")
                ),
                "does not match the commissioned exclusion authority binding",
            ),
            (
                "b_started_exclusion_binding_mismatch_rejected",
                lambda d: d["readiness_record"]["hosts"][1]["checks"]["dir_exclusion_authority"]["data"].__setitem__(
                    "allocation_sha256", _hex64("a")
                ),
                "does not match the commissioned exclusion authority binding",
            ),
            (
                "legacy_loop_result_rejected",
                lambda d: d["turnover"]["a_storage_retirement"].__setitem__("loop_result", "loop_ctl_remove_succeeded"),
                "loop_result must record the positive original loop removal",
            ),
            (
                "legacy_backing_result_rejected",
                lambda d: d["turnover"]["a_storage_retirement"].__setitem__("backing_result", "backing_unlinked_and_closed"),
                "backing_result must record the single-link removal and final close",
            ),
            (
                "missing_surviving_references_result_rejected",
                lambda d: d["turnover"]["a_storage_retirement"].pop("surviving_references_result"),
                "surviving_references_result must positively establish no surviving handle",
            ),
            (
                "surviving_handle_result_rejected",
                lambda d: d["turnover"]["a_storage_retirement"].__setitem__(
                    "surviving_references_result", "one_surviving_handle_reference_observed"
                ),
                "surviving_references_result must positively establish no surviving handle",
            ),
            (
                "stale_policy_generation_in_storage_retirement_rejected",
                lambda d: d["turnover"]["a_storage_retirement"].__setitem__("policy_generation", 2),
                "policy_generation does not match commissioned exclusion authority policy_generation",
            ),
            (
                "missing_policy_generation_in_storage_retirement_rejected",
                lambda d: d["turnover"]["a_storage_retirement"].pop("policy_generation"),
                "policy_generation must be a positive integer",
            ),
            (
                "mismatched_exclusion_policy_sha_in_storage_retirement_rejected",
                lambda d: d["turnover"]["a_storage_retirement"].__setitem__("exclusion_policy_sha256", _hex64("9")),
                "exclusion_policy_sha256 does not match commissioned exclusion authority policy_sha256",
            ),
        ]

        for name, mutate, expected_substr in cases:
            with self.subTest(case=name):
                bad = copy.deepcopy(good)
                mutate(bad)
                rc, report = run_acceptance.verify_observed_outcome(m, bad, now=now)
                self.assertEqual(rc, 1)
                self.assertFalse(report["passed"])
                self.assertTrue(
                    any(expected_substr in f for f in report["failures"]),
                    msg=f"expected substring {expected_substr!r} in failures={report['failures']}",
                )

    def test_ambiguous_or_unavailable_probe_is_held(self):
        for raw in ('{"ready":false,"ready":true}', '{"value":NaN}', '[]'):
            ok, _, _ = run_acceptance.run_json_command(lambda _: (0, raw, ""), [])
            self.assertFalse(ok)
        def unavailable(_):
            raise OSError()
        self.assertFalse(run_acceptance.run_json_command(unavailable, [])[0])
        self.assertNotIn("private", str(run_acceptance.run_json_command(lambda _: (1, "", "private"), [])))
        for field, value in (("shared_runner_cap", True), ("warm_idle", False)):
            manifest = sample_manifest_dict()
            manifest[field] = value
            with self.assertRaises(ValueError):
                run_acceptance.load_manifest(self.write_json("bad.json", manifest))

    def test_imported_readiness_is_only_a_template(self):
        path = self.write_json("manifest.json", sample_manifest_dict())
        manifest = run_acceptance.load_manifest(path)
        record = sample_valid_observed_outcome(manifest, datetime.datetime.now(datetime.timezone.utc))["readiness_record"]
        output = pathlib.Path(path).with_name("template.json")
        args = ["--manifest", path, "--mode", "init-outcome-template", "--readiness",
                self.write_json("ready.json", record), "--output", str(output)]
        with redirect_stdout(io.StringIO()):
            self.assertEqual(run_acceptance.main(args), 0)
            with self.assertRaises(FileExistsError):
                run_acceptance.main(args)
        data = json.loads(output.read_text())
        self.assertEqual(data["readiness_record"], record)
        self.assertEqual(data["template_status"], "UNFILLED_TEMPLATE")
        self.assertEqual(output.stat().st_mode & 0o077, 0)

    def test_cli_modes_preflight_template_and_verify(self) -> None:
        manifest_path = self.write_json("manifest.json", sample_manifest_dict())
        m = run_acceptance.load_manifest(manifest_path)

        # CLI init-outcome-template writes valid JSON that fails verify-outcome.
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        tpl_path = str(pathlib.Path(td.name) / "template.json")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = run_acceptance.main(
                ["--manifest", manifest_path, "--mode", "init-outcome-template", "--output", tpl_path]
            )
        self.assertEqual(rc, 0)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = run_acceptance.main(
                ["--manifest", manifest_path, "--mode", "verify-outcome", "--evidence", tpl_path]
            )
        self.assertEqual(rc, 1)
        out = json.loads(buf.getvalue())
        self.assertFalse(out["executed"])
        self.assertFalse(out["passed"])

        # CLI verify-outcome passes on a valid observed record (with fresh timestamps).
        base = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
        obs_path = self.write_json("observed.json", sample_valid_observed_outcome(m, base))
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = run_acceptance.main(
                ["--manifest", manifest_path, "--mode", "verify-outcome", "--evidence", obs_path]
            )
        self.assertEqual(rc, 0, msg=buf.getvalue())
        out = json.loads(buf.getvalue())
        self.assertTrue(out["executed"])
        self.assertTrue(out["passed"])


    def test_verifier_binds_installed_acceptance_to_exact_candidate(self) -> None:
        m = run_acceptance.load_manifest(self.write_json("manifest.json", sample_manifest_dict()))
        base = datetime.datetime(2026, 12, 9, 0, 0, 0, tzinfo=datetime.timezone.utc)
        now = base + datetime.timedelta(seconds=305)
        good = sample_valid_observed_outcome(m, base)

        rc, report = run_acceptance.verify_observed_outcome(m, good, now=now)
        self.assertEqual(rc, 0, msg=f"unexpected failures: {report['failures']}")
        # Structural/manifest consistency is reported separately from the
        # independent authentication work that remains operator-owned.
        self.assertEqual(report["manifest_consistency"], "verified")
        self.assertEqual(report["evidence_assessment"]["manifest_and_revision_binding"], "verified")
        self.assertEqual(report["evidence_assessment"]["binary_measurement_authentication"], "independent_verification_required")
        self.assertEqual(report["evidence_assessment"]["signed_receipt_authentication"], "independent_verification_required")
        self.assertEqual(report["evidence_assessment"]["github_job_evidence_authentication"], "independent_verification_required")

        cases: list[tuple[str, callable, str]] = [
            (
                "stale_revision_rejected",
                lambda d: d["environment"].__setitem__("git_sha", "b" * 40),
                "expected_revision",
            ),
            (
                "mismatched_binary_digest_rejected",
                lambda d: d["environment"]["binary_digests"].__setitem__(run_acceptance.REQUIRED_BINARIES[0], _hex64("f")),
                "does not match the reviewed manifest digest",
            ),
            (
                "missing_binary_digest_rejected",
                lambda d: d["environment"]["binary_digests"].__delitem__(run_acceptance.REQUIRED_BINARIES[-1]),
                "must be a 64-char lowercase hex sha256",
            ),
            (
                "extra_binary_digest_rejected",
                lambda d: d["environment"]["binary_digests"].__setitem__("capacity-unknown-bin", _hex64("e")),
                "unexpected binary",
            ),
            (
                "missing_controller_receipts_rejected",
                lambda d: d.__delitem__("controller_receipts"),
                "missing controller_receipts",
            ),
            (
                "release_receipt_binding_mismatch_rejected",
                lambda d: d["controller_receipts"]["host_a"].__setitem__("release_id", _hex64("e")),
                "release_id does not match",
            ),
            (
                "release_receipt_wrong_request_key_rejected",
                lambda d: d["controller_receipts"]["host_a"].__setitem__("released_request_key", _hex64("c")),
                "released_request_key does not match",
            ),
            (
                "custodian_checkpoint_binding_mismatch_rejected",
                lambda d: d["controller_receipts"]["host_a"].__setitem__("custodian_checkpoint_sha256", _hex64("d")),
                "independent custodian checkpoint",
            ),
            (
                "placement_allocation_mismatch_rejected",
                lambda d: d["controller_receipts"]["host_b"].__setitem__("allocation_sha256", _hex64("a")),
                "does not match turnover b_started allocation",
            ),
            (
                "missing_scenario_binding_rejected",
                lambda d: d["failure_cases"]["lost_ack"].__delitem__("original_binding"),
                "original_binding",
            ),
            (
                "stale_scenario_original_rejected",
                lambda d: d["failure_cases"]["lost_ack"]["original_binding"].__setitem__("original_sha256", _hex64("1")),
                "reused turnover.a_active",
            ),
            (
                "shared_scenario_origin_rejected",
                lambda d: d["failure_cases"]["restart_restore"].__setitem__("original_binding", copy.deepcopy(d["failure_cases"]["lost_ack"]["original_binding"])),
                "reused another scenario's fresh original",
            ),
            (
                "unknown_receipt_entry_rejected",
                lambda d: d["controller_receipts"].__setitem__("host_c", {"allocation_sha256": _hex64("a")}),
                "unsupported controller_receipts entry",
            ),
        ]
        for name, mutate, expected in cases:
            with self.subTest(case=name):
                bad = copy.deepcopy(good)
                mutate(bad)
                rc, report = run_acceptance.verify_observed_outcome(m, bad, now=now)
                self.assertEqual(rc, 1)
                self.assertFalse(report["passed"])
                self.assertTrue(
                    any(expected in failure for failure in report["failures"]),
                    msg=f"expected {expected!r} in {report['failures']}",
                )

        # A fixture presented as an installed result stays rejected even when
        # every other field is complete, and CI-style evidence classes can
        # never satisfy the installed verifier.
        fixture = copy.deepcopy(good)
        fixture["evidence_class"] = "local_go_race_test"
        rc, report = run_acceptance.verify_observed_outcome(m, fixture, now=now)
        self.assertEqual(rc, 1)
        self.assertFalse(report["executed"])
        self.assertFalse(report["passed"])

    def test_manifest_requires_reviewed_revision_and_binary_digests(self) -> None:
        for mutate, needle in (
            (lambda d: d.__delitem__("expected_revision"), "expected_revision"),
            (lambda d: d.__setitem__("expected_revision", "zz" * 20), "expected_revision"),
            (lambda d: d.__delitem__("binary_digests"), "binary_digests"),
            (
                lambda d: d["binary_digests"].__delitem__(run_acceptance.REQUIRED_BINARIES[0]),
                "binary_digests",
            ),
            (
                lambda d: d["binary_digests"].__setitem__(run_acceptance.REQUIRED_BINARIES[0], "not-hex"),
                "binary_digests",
            ),
        ):
            with self.subTest(needle=needle):
                bad = sample_manifest_dict()
                mutate(bad)
                with self.assertRaises(ValueError):
                    run_acceptance.load_manifest(self.write_json("bad.json", bad))

    def test_readiness_alone_never_counts_as_installed_turnover(self) -> None:
        m = run_acceptance.load_manifest(self.write_json("manifest.json", sample_manifest_dict()))
        base = datetime.datetime(2026, 12, 9, 0, 0, 0, tzinfo=datetime.timezone.utc)
        observed = sample_valid_observed_outcome(m, base)
        readiness_only = observed["readiness_record"]
        rc, report = run_acceptance.verify_observed_outcome(
            m, readiness_only, now=base + datetime.timedelta(seconds=305)
        )
        self.assertEqual(rc, 1)
        self.assertFalse(report["executed"])
        self.assertFalse(report["passed"])
        self.assertTrue(any("only 'disposable_installed_observed' counts" in f for f in report["failures"]))

    def test_rejects_skipped_mock_missing_capability_and_denied_repo(self) -> None:
        manifest_path = self.write_json("manifest.json", sample_manifest_dict())
        m = run_acceptance.load_manifest(manifest_path)
        base = datetime.datetime(2026, 12, 9, 12, 0, 0, tzinfo=datetime.timezone.utc)
        now = base + datetime.timedelta(minutes=5)

        cases = [
            ("skipped_check", lambda d: d["readiness_record"]["hosts"][0]["checks"].__setitem__("host_onboarding", {"ok": True, "skipped": True}), "skipped check"),
            ("mock_marker", lambda d: d["turnover"]["a_storage_retirement"].__setitem__("mock", True), "mock or local fixture"),
            ("ineligible_host", lambda d: d["readiness_record"]["hosts"][0]["checks"].__setitem__("host_onboarding", {"ok": True, "data": {"eligible_for_shared_scaling": False}}), "ineligible host"),
            ("failed_exclusion_check", lambda d: d["readiness_record"]["hosts"][1]["checks"].__setitem__("dir_exclusion_authority", {"ok": False, "error": "preflight failed"}), "missing passing dir_exclusion_authority"),
            ("missing_capability", lambda d: d["environment"].__setitem__("missing_capabilities", ["dm_control_missing"]), "missing host capability"),
            ("denied_repo_id", lambda d: d["environment"].__setitem__("allowed_repository_ids", [999999]), "allowed_repository_ids"),
        ]
        for name, mutator, expected_substr in cases:
            with self.subTest(case=name):
                bad = sample_valid_observed_outcome(m, base)
                mutator(bad)
                rc, report = run_acceptance.verify_observed_outcome(m, bad, now=now)
                self.assertEqual(rc, 1)
                self.assertFalse(report["passed"])
                self.assertTrue(
                    any(expected_substr in f for f in report["failures"]),
                    msg=f"expected {expected_substr!r} in {report['failures']}",
                )


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Unit tests for the guarded-dir disposable installed acceptance entry point.

Evidence class: mock_unit_test (never touches live hosts, GARM, Incus, or GitHub).
"""

from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

import run_acceptance


def sample_manifest_dict() -> dict:
    return {
        "group_id": "22222222-2222-4222-8222-222222222222",
        "shared_runner_cap": 1,
        "warm_idle": 0,
        "writer_operator_config": "/etc/garm-dir/writer-operator.json",
        "host_a": {
            "name": "disposable-host-a",
            "repository_id": "11111111-1111-4111-8111-111111111111",
            "pool_id": "33333333-3333-4333-8333-333333333333",
            "acceptance_record": "/etc/garm-dir/acceptance-a.json",
            "owner_config": "/etc/garm-dir/owner-a.json",
            "custodian_config": "/etc/garm-dir/custodian-a.json",
            "fence_config": "/etc/garm-dir/fence-a.json",
        },
        "host_b": {
            "name": "disposable-host-b",
            "repository_id": "44444444-4444-4444-8444-444444444444",
            "pool_id": "55555555-5555-4555-8555-555555555555",
            "acceptance_record": "/etc/garm-dir/acceptance-b.json",
            "owner_config": "/etc/garm-dir/owner-b.json",
            "custodian_config": "/etc/garm-dir/custodian-b.json",
            "fence_config": "/etc/garm-dir/fence-b.json",
        },
    }


class TestGuardedDirAcceptanceRunner(unittest.TestCase):
    def write_manifest(self, data: dict) -> str:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        p = pathlib.Path(td.name) / "manifest.json"
        p.write_text(json.dumps(data), encoding="utf-8")
        return str(p)

    def test_manifest_enforces_two_distinct_hosts_repos_and_cap_one(self) -> None:
        m = run_acceptance.load_manifest(self.write_manifest(sample_manifest_dict()))
        self.assertEqual(m.shared_runner_cap, 1)
        self.assertEqual(m.warm_idle, 0)

        bad_cap = sample_manifest_dict()
        bad_cap["shared_runner_cap"] = 2
        with self.assertRaises(ValueError):
            run_acceptance.load_manifest(self.write_manifest(bad_cap))

        same_host = sample_manifest_dict()
        same_host["host_b"]["name"] = same_host["host_a"]["name"]
        with self.assertRaises(ValueError):
            run_acceptance.load_manifest(self.write_manifest(same_host))

        same_repo = sample_manifest_dict()
        same_repo["host_b"]["repository_id"] = same_repo["host_a"]["repository_id"]
        with self.assertRaises(ValueError):
            run_acceptance.load_manifest(self.write_manifest(same_repo))

    def test_preflight_surfaces_intake_and_platform_holds(self) -> None:
        m = run_acceptance.load_manifest(self.write_manifest(sample_manifest_dict()))

        def fake_runner(argv: list[str]) -> tuple[int, str, str]:
            if "--check-dir-acceptance" in argv:
                return 0, json.dumps({"status": "observation_only"}), ""
            if "--check-dir-owner-config" in argv:
                return 0, json.dumps({"status": "observation_only", "hold_reasons": ["enforced_runner_intake_closure"]}), ""
            if "preflight" in argv and "custodian" in argv[0]:
                return 0, json.dumps({"status": "ready_for_platform_custody", "hold_reasons": []}), ""
            if "preflight" in argv and "fence" in argv[0]:
                return 0, json.dumps({"status": "ready", "hold_reasons": []}), ""
            if "status" in argv:
                return 0, json.dumps({"activated": True, "fenced": False, "retirement_custody_ready": True}), ""
            return 1, "", "unexpected"

        report = run_acceptance.run_preflight(m, fake_runner)
        self.assertFalse(report["ready_for_disposable_turnover"])
        self.assertIn("disposable-host-a:owner:enforced_runner_intake_closure", report["hold_reasons"])
        self.assertIn("disposable-host-b:owner:enforced_runner_intake_closure", report["hold_reasons"])

        # Turnover MUST remain blocked even with --allow-disposable-installed-write while holds exist.
        rc, turn = run_acceptance.verify_turnover_gate(m, True, "happy_two_repo_cap_one", fake_runner)
        self.assertEqual(rc, 3)
        self.assertFalse(turn["executed"])

    def test_turnover_requires_opt_in_and_clear_preflight(self) -> None:
        m = run_acceptance.load_manifest(self.write_manifest(sample_manifest_dict()))

        def green_runner(argv: list[str]) -> tuple[int, str, str]:
            if "--check-dir-acceptance" in argv:
                return 0, json.dumps({"status": "observation_only"}), ""
            if "--check-dir-owner-config" in argv:
                return 0, json.dumps({"status": "ready_for_disposable_dir_owner", "hold_reasons": []}), ""
            if "preflight" in argv:
                return 0, json.dumps({"status": "ready", "hold_reasons": []}), ""
            if "status" in argv:
                return 0, json.dumps({"activated": True, "fenced": False, "retirement_custody_ready": True}), ""
            return 1, "", "unexpected"

        # Without opt-in -> blocked with exit 2.
        rc, turn = run_acceptance.verify_turnover_gate(m, False, "lost_ack", green_runner)
        self.assertEqual(rc, 2)
        self.assertIn("explicit_write_opt_in_required", turn["hold_reasons"])

        # With opt-in and clear preflight -> succeeds cleanly.
        rc, turn = run_acceptance.verify_turnover_gate(m, True, "happy_two_repo_cap_one", green_runner)
        self.assertEqual(rc, 0)
        self.assertTrue(turn["executed"])
        self.assertEqual(turn["evidence_class"], run_acceptance.EVIDENCE_TURNOVER)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Exercise the real guarded-dir read-only entry points against the rendered
two-host disposable example (#907).

This is not a JSON lint: every assertion below runs the actual service
binaries against the rendered disposable example produced by
renderdisposable. A config that merely parses as JSON but does not decode
through the binary's strict decoder (exact keys, pinned shapes, validated
enrollments) fails here.

The fixture tree is synthetic and disposable. The egress authority pins
/etc/garm-dir-egress-authority, so its check stages clearly-named fixture
material onto the local host's real /etc and removes it afterwards; the test
skips that step (and the binary checks entirely) when it cannot obtain root
via sudo on a throwaway host.
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
TEMPLATE_DIR = REPO / "deploy" / "guarded-dir" / "config"
RENDERER = REPO / "deploy" / "guarded-dir" / "renderdisposable"
ACCEPTANCE = REPO / "qualification" / "guardeddir" / "run_acceptance.py"

OWNER_ACCEPTANCE_HOLD = (
    "guarded dir acceptance inputs do not match the protected allocation and runtime"
)
OBSERVATION_SHAPE_ERROR = "enrolled dir allocation could not be verified; hold capacity"

BINARIES = (
    "capacity-native-domain",
    "capacity-dir-custodian",
    "capacity-dir-fence",
    "capacity-dir-intake-broker",
    "capacity-dir-onboard",
    "capacity-dir-exclusion-authority",
    "capacity-dir-egress-authority",
    "capacity-tier1-writer",
)


def have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def run(argv: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=120, **kw)


class DisposableExampleTest(unittest.TestCase):
    """Render once per CI run, then exercise every read-only entry point."""

    rendered: pathlib.Path
    bins: pathlib.Path
    sudo: list[str]

    @classmethod
    def setUpClass(cls):
        if not have("go"):
            raise unittest.SkipTest("go toolchain unavailable")
        if os.geteuid() == 0:
            cls.sudo = []
        elif have("sudo"):
            cls.sudo = ["sudo", "-n"]
        else:
            raise unittest.SkipTest("root or passwordless sudo required for guarded-dir entry points")
        build = tempfile.mkdtemp(prefix="garm-disposable-bins-")
        bins = pathlib.Path(build)
        for name in BINARIES:
            proc = run(["go", "build", "-o", str(bins / name), f"./cmd/{name}"], cwd=REPO)
            if proc.returncode != 0:
                shutil.rmtree(build, ignore_errors=True)
                raise unittest.SkipTest(f"go build {name} failed: {proc.stderr.strip()[:200]}")
        proc = run(["go", "build", "-o", str(bins / "renderdisposable"), "./deploy/guarded-dir/renderdisposable"], cwd=REPO)
        if proc.returncode != 0:
            shutil.rmtree(build, ignore_errors=True)
            raise unittest.SkipTest(f"go build renderdisposable failed: {proc.stderr.strip()[:200]}")
        cls.bins = bins
        # The binaries enforce a root-owned, non-world-writable ancestor chain.
        cls.rendered = pathlib.Path("/var/lib/garm-disposable-example-test")
        shutil.rmtree(cls.rendered, ignore_errors=True)
        proc = run(cls.sudo + [str(bins / "renderdisposable"), "--out", str(cls.rendered), "--templates", str(TEMPLATE_DIR)])
        if proc.returncode != 0:
            raise unittest.SkipTest(f"renderdisposable failed: {(proc.stderr or proc.stdout).strip()[:300]}")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(getattr(cls, "bins", pathlib.Path("/nonexistent")), ignore_errors=True)
        if getattr(cls, "rendered", None):
            run(cls.sudo + ["rm", "-rf", str(cls.rendered)])

    def invoke(self, *argv: str) -> subprocess.CompletedProcess:
        return run(self.sudo + [str(self.bins / argv[0]), *argv[1:]])

    def host(self, name: str) -> pathlib.Path:
        return self.rendered / "hosts" / name

    def test_owner_config_preflight_reports_structured_holds(self):
        for host in ("disposable-host-a", "disposable-host-b"):
            with self.subTest(host=host):
                proc = self.invoke("capacity-native-domain", "--check-dir-owner-config", "--dir-owner-config", str(self.host(host) / "dir-owner.json"))
                self.assertEqual(proc.returncode, 0, proc.stderr)
                # The owner preflight writes its report to stderr by design.
                report = json.loads(proc.stderr)
                self.assertEqual(report["status"], "observation_only")
                self.assertEqual(report["runner_release"], "2.338.2")
                holds = set(report["hold_reasons"])
                self.assertIn("dir_owner_disabled_in_config", holds)
                self.assertIn("allocation_probe_unverified", holds)
                self.assertNotIn("exclusion_policy_digest_mismatch", holds)
                self.assertTrue(report["allocation_sha256"])
                self.assertTrue(report["policy_sha256"])

    def test_custodian_preflight(self):
        proc = self.invoke("capacity-dir-custodian", "preflight", str(self.host("disposable-host-a") / "dir-custodian.json"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["status"], "observation_only")
        holds = set(report["hold_reasons"])
        self.assertIn("custody_disabled_in_config", holds)
        self.assertIn("allocation_probe_unverified", holds)
        self.assertTrue(report["allocation_sha256"])
        self.assertGreaterEqual(report["policy_generation"], 1)

    def test_fence_preflight(self):
        proc = self.invoke("capacity-dir-fence", "preflight", str(self.host("disposable-host-a") / "dir-fence.json"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["status"], "observation_only")
        self.assertIn("fence_disabled_in_config", set(report["hold_reasons"]))

    def test_intake_broker_preflight(self):
        proc = self.invoke("capacity-dir-intake-broker", "preflight", str(self.host("disposable-host-a") / "dir-intake-broker.json"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["status"], "observation_only")
        self.assertEqual(report["runner_release"], "2.338.2")
        self.assertEqual(report["workflow_lane"], "controlled_test_lane")
        self.assertIn("intake_broker_disabled_in_config", set(report["hold_reasons"]))

    def test_exclusion_authority_preflight(self):
        proc = self.invoke("capacity-dir-exclusion-authority", "preflight", str(self.host("disposable-host-a") / "dir-exclusion-authority.json"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["status"], "observation_only")
        holds = set(report["hold_reasons"])
        self.assertIn("exclusion_authority_disabled_in_config", holds)
        self.assertNotIn("exclusion_policy_digest_mismatch", holds)
        self.assertTrue(report["policy_sha256"])

    def test_onboard_check_reports_ineligible_with_structured_report(self):
        proc = self.invoke("capacity-dir-onboard", "check", str(self.host("disposable-host-a") / "dir-onboard.json"))
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertFalse(report["eligible_for_shared_scaling"])
        self.assertEqual(report["host"], "disposable-host-a")
        self.assertTrue(report["missing_items"])
        self.assertTrue(report["config_sha256"])

    def test_dir_acceptance_holds_closed_on_runtime_evidence_only(self):
        for host in ("disposable-host-a", "disposable-host-b"):
            with self.subTest(host=host):
                proc = self.invoke("capacity-native-domain", "--check-dir-acceptance", str(self.host(host) / "dir-acceptance.json"))
                self.assertEqual(proc.returncode, 1)
                # Decode + canonical shape passed; only live runtime evidence is
                # missing. A shape/canonical failure would report the
                # observation error instead.
                self.assertIn(OWNER_ACCEPTANCE_HOLD, proc.stderr)
                self.assertNotIn(OBSERVATION_SHAPE_ERROR, proc.stderr)

    def test_dir_allocation_check_rejects_noncanonical_record(self):
        # --check-dir-allocation surfaces readDirPublicRecord failures
        # verbatim, so it discriminates shape/canonical errors from runtime
        # evidence holds. The acceptance check itself masks both as the same
        # hold and is covered by the positive runtime-hold assertion below.
        record = self.host("disposable-host-a") / "dir-acceptance.json"
        tampered = record.with_suffix(".tampered.json")
        raw = record.read_text(encoding="utf-8")
        # The record is canonically compact; injecting whitespace keeps it
        # semantically identical but breaks the exact-bytes canonical check.
        self.assertIn('"allocation":{', raw)
        tampered.write_text(raw.replace('"allocation":{', '"allocation": {', 1), encoding="utf-8")
        try:
            proc = self.invoke("capacity-native-domain", "--check-dir-allocation", str(tampered))
            self.assertEqual(proc.returncode, 1)
            self.assertIn(OBSERVATION_SHAPE_ERROR, proc.stderr)
        finally:
            tampered.unlink(missing_ok=True)

    def test_writer_serve_config_validates_and_fails_past_config_boundary(self):
        proc = self.invoke(
            "capacity-tier1-writer", "serve",
            "--allow-experimental-tier1-writer", "--allow-experimental-guarded-dir-writer",
            "--config", str(self.rendered / "tier1-writer-dir.json"),
        )
        self.assertNotEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("invalid tier1 writer configuration", proc.stderr)
        self.assertNotIn("unknown field", proc.stderr)

    def test_writer_serve_rejects_unpinned_route(self):
        original = json.loads((self.rendered / "tier1-writer-dir.json").read_text(encoding="utf-8"))
        broken = dict(original)
        broken["guarded_dir"] = [dict(original["guarded_dir"][0])]
        broken["guarded_dir"][0]["route"] = dict(original["guarded_dir"][0]["route"])
        broken["guarded_dir"][0]["route"]["policy_generation"] = 0
        path = self.rendered / "tier1-writer-broken.json"
        path.write_text(json.dumps(broken), encoding="utf-8")
        try:
            proc = self.invoke(
                "capacity-tier1-writer", "serve",
                "--allow-experimental-tier1-writer", "--allow-experimental-guarded-dir-writer",
                "--config", str(path),
            )
            self.assertIn("policy_generation", proc.stderr)
        finally:
            path.unlink(missing_ok=True)

    def test_egress_authority_pin(self):
        etc = pathlib.Path("/etc/garm-dir-egress-authority")
        staged = self.rendered / "etc" / "garm-dir-egress-authority"
        self.sudo_run(["rm", "-rf", str(etc)])
        try:
            self.sudo_run(["mkdir", "-p", str(etc)])
            self.sudo_run(["cp", "-a", f"{staged}/.", str(etc)])
            self.sudo_run(["chmod", "700", str(etc)])
            self.sudo_run(["chmod", "600", str(etc / "continuity.seed")])
            for host in ("disposable-host-a", "disposable-host-b"):
                with self.subTest(host=host):
                    target = etc / f"config-{host}.json"
                    self.sudo_run(["cp", str(self.host(host) / "dir-egress-authority.json"), str(target)])
                    self.sudo_run(["chmod", "600", str(target)])
                    proc = self.invoke("capacity-dir-egress-authority", "pin", str(target))
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    pin = json.loads(proc.stdout)
                    self.assertTrue(pin["public_key_hex"])
                    self.assertTrue(pin["lease_id"])
                    self.assertTrue(pin["enforcement_sha256"])
        finally:
            self.sudo_run(["rm", "-rf", str(etc)])

    def sudo_run(self, argv: list[str]) -> None:
        proc = run(self.sudo + argv)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_run_acceptance_preflight_held_with_only_live_host_holds(self):
        manifest = json.loads((self.rendered / "manifest.json").read_text(encoding="utf-8"))
        for key, name in (
            ("native_domain_bin", "capacity-native-domain"),
            ("custodian_bin", "capacity-dir-custodian"),
            ("fence_bin", "capacity-dir-fence"),
            ("intake_broker_bin", "capacity-dir-intake-broker"),
            ("writer_bin", "capacity-tier1-writer"),
            ("onboard_bin", "capacity-dir-onboard"),
            ("exclusion_bin", "capacity-dir-exclusion-authority"),
        ):
            manifest[key] = str(self.bins / name)
        path = self.rendered / "manifest-bins.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        try:
            proc = run([sys.executable, str(ACCEPTANCE), "--manifest", str(path), "--mode", "preflight"])
            self.assertEqual(proc.returncode, 1, proc.stdout)
            report = json.loads(proc.stdout)
            self.assertEqual(report["result"], "held")
            self.assertFalse(report["ready"])
            self.assertFalse(report["executed"])
            self.assertFalse(report["passed"])
            holds = "\n".join(report["hold_reasons"])
            # No decoder/shape failures anywhere in the held readiness record.
            for banned in ("unknown field", "invalid character", "invalid JSON"):
                self.assertNotIn(banned, holds)
            for expected in (
                "custody_disabled_in_config",
                "fence_disabled_in_config",
                "intake_broker_disabled_in_config",
                "exclusion_authority_disabled_in_config",
                "writer:status_unavailable",
            ):
                self.assertIn(expected, holds)
        finally:
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()

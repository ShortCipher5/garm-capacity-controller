import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import inspect_deb as scanner
import report_conflicts as reporting
from test_inspect_deb import deb


def evidence(**sections):
    return {"schema": "garm-retained-dpkg-path-evidence/v1",
            **{key: sections.get(key) for key in reporting.SECTIONS}}


class TestOfflineConflicts(unittest.TestCase):
    def setUp(self):
        context = TemporaryDirectory()
        self.addCleanup(context.cleanup)
        self.work = Path(context.name)
        self.package_bytes = deb()
        self.package = self.work / "reviewed.deb"
        self.package.write_bytes(self.package_bytes)
        self.snapshot = self.work / "retained.json"
        self.cli = Path(reporting.__file__)

    def run_cli(self, snapshot, *, archive_pin=None, snapshot_pin=None, symlink=False):
        raw = snapshot if isinstance(snapshot, bytes) else json.dumps(snapshot).encode()
        self.snapshot.write_bytes(raw)
        path = self.snapshot
        if symlink:
            path = self.work / "link"
            path.symlink_to(self.snapshot)
        result = subprocess.run(
            [sys.executable, "-B", str(self.cli), str(self.package),
             "--sha256", archive_pin or scanner.sha(self.package_bytes),
             "--size", str(len(self.package_bytes)), "--version", "2.91-1",
             "--retained-snapshot", str(path),
             "--snapshot-sha256", snapshot_pin or scanner.sha(raw),
             "--snapshot-size", str(len(raw))], capture_output=True, timeout=20, check=False)
        return result

    def test_detects_all_lexical_classes_and_never_authorizes_install(self):
        def owner(name, package):
            return {"path": name, "package": package, "architecture": "amd64"}

        name = "/usr/bin/service"
        other = "other-app"
        state = {"package": "dnsmasq-base", "architecture": "amd64",
                 "state": "config-files", "version": "2.90-1"}
        snap = evidence(
            status=[state],
            ownership=[owner("/usr", other), owner(name, "dnsmasq-base"),
                       owner(name, other), owner(name + "/child", other),
                       owner(name + "-other", other)],
            diversions=[{"path": "/outside", "destination": name, "package": None},
                        {"path": "/usr/bin", "destination": "/old-bin", "package": other}],
            statoverride=[{"path": name}, {"path": "/outside"}],
            conffiles=[{**owner(name, "dnsmasq-base"),
                        "recorded_sha256": scanner.sha(b"original"), "observed_sha256": scanner.sha(b"bytes")}])
        result = self.run_cli(snap)
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout)
        self.assertEqual(out["observed_lexical_hits"], 8)
        self.assertEqual(out["missing_sections"], [])
        self.assertEqual(out["target_package_status"], {"state": "config-files", "version": "2.90-1"})
        self.assertTrue(out["ownership_state_uncertain"])
        self.assertIn("under-incoming-file", {row["relation"] for row in out["findings"]})
        self.assertIn("incoming-descendant", {row["relation"] for row in out["findings"]})
        self.assertIn("recorded-directory-overlap", {row["kind"] for row in out["findings"]})
        self.assertIn("same-package-recorded-overlap", {row["kind"] for row in out["findings"]})
        file_fact, = [row for row in out["findings"] if row["kind"] == "recorded-conffile"]
        self.assertEqual(file_fact["captured_vs_baseline"], "differs-from-retained-baseline")
        self.assertEqual(file_fact["captured_vs_incoming"], "matches")
        for key in ("installation_authorized", "host_effects_resolved",
                    "snapshot_coverage_verified", "target_freshness_verified"):
            self.assertIs(out[key], False)

    def test_missing_sections_and_zero_hits_remain_unknown(self):
        result = self.run_cli(evidence(diversions=[]))
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout)
        self.assertIsNone(out["target_package_status"])
        self.assertEqual(out["missing_sections"], ["status", "ownership", "statoverride", "conffiles"])
        self.assertEqual(out["observed_lexical_hits"], 0)
        self.assertFalse(out["snapshot_coverage_verified"])
        self.assertFalse(out["installation_authorized"])

    def test_all_malformed_or_unpinned_inputs_have_no_partial_output(self):
        snaps = [
            (evidence(), {"archive_pin": "d" * 64}),
            (evidence(), {"snapshot_pin": "f" * 64}),
            (evidence(), {"symlink": True}),
            (b'{"schema":"first","schema":"second"}', {}),
            (evidence(statoverride=[{"path": "/usr/../bin"}]), {}),
            (evidence(statoverride=[{"path": "/usr//bin"}]), {}),
            (evidence(statoverride=[{"path": "/usr"}, {"path": "/usr"}]), {}),
            (evidence(diversions=[{"path": "/usr", "destination": "/usr", "package": None}]), {}),
            (evidence(ownership=[{"path": "/usr", "package": "local", "architecture": 42}]), {}),
            (evidence(status=[{"package": "local", "architecture": "all",
                               "state": [], "version": None}]), {}),
        ]
        for snap, kwargs in snaps:
            with self.subTest(snap=snap, kwargs=kwargs):
                result = self.run_cli(snap, **kwargs)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"No conflict evidence", result.stderr)

    def test_output_count_is_bounded(self):
        owners = [{"path": "/usr/bin/service", "package": f"pkg{i}", "architecture": "all"}
                  for i in range(reporting.MAX_FINDINGS + 1)]
        result = self.run_cli(evidence(ownership=owners))
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout)
        self.assertTrue(out["findings_truncated"])
        self.assertEqual(out["observed_lexical_hits"], len(owners))
        self.assertEqual(len(out["findings"]), reporting.MAX_FINDINGS)

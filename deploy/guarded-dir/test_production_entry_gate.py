import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from production_entry_gate import SHA_RE, cmd_validate, cmd_verify_child, cmd_status_state
import argparse


def ns(**kw):
    return argparse.Namespace(**kw)


class GateTest(unittest.TestCase):
    def test_sha_accepts_full_commit_id(self):
        self.assertTrue(SHA_RE.match("a" * 40))
        for bad in ["a" * 64, "A" * 40, "a" * 39, "a" * 41, "g" * 40, "a" * 39 + "-", "a" * 38 + "/x"]:
            self.assertFalse(SHA_RE.match(bad), bad)

    def _approve(self, root, sha):
        approvals = os.path.join(root, "approvals")
        os.makedirs(approvals, exist_ok=True)
        with open(os.path.join(approvals, "cj.txt"), "w") as fh:
            fh.write(sha + "\n")

    def _gh(self, script):
        bindir = tempfile.mkdtemp()
        path = os.path.join(bindir, "gh")
        with open(path, "w") as fh:
            fh.write("#!/bin/sh\n" + script)
        os.chmod(path, 0o755)
        old = os.environ.get("PATH", "")
        os.environ["PATH"] = bindir + os.pathsep + old
        self.addCleanup(lambda: os.environ.__setitem__("PATH", old))

    def test_missing_approval_refuses_before_any_call(self):
        root = tempfile.mkdtemp()
        called = []
        self._gh('echo should-not-run >> "$GH_MARKER"' if False else f'echo ran >> {root}/called')
        sha = "b" * 40
        with self.assertRaises(SystemExit):
            cmd_validate(ns(sha=sha, repository="o/r", evidence_dir=root))
        self.assertFalse(os.path.exists(os.path.join(root, "called")))

    def test_approved_resolves_and_validates(self):
        root = tempfile.mkdtemp()
        sha = "c" * 40
        self._approve(root, sha)
        self._gh(f'[ "$1" = "api" ] && echo "{sha}"')
        cmd_validate(ns(sha=sha, repository="o/r", evidence_dir=root))

    def test_approval_must_match_exact_sha(self):
        root = tempfile.mkdtemp()
        self._approve(root, "d" * 40)
        self._gh(f'echo {"e" * 40}')
        with self.assertRaises(SystemExit):
            cmd_validate(ns(sha="e" * 40, repository="o/r", evidence_dir=root))

    def test_api_mismatch_refuses(self):
        root = tempfile.mkdtemp()
        sha = "f" * 40
        self._approve(root, sha)
        self._gh('echo 0000000000000000000000000000000000000000')
        with self.assertRaises(SystemExit):
            cmd_validate(ns(sha=sha, repository="o/r", evidence_dir=root))

    def test_verify_child_requires_exactly_one_pass(self):
        child = "TestAllocateStorageProductionEntryFreshAndResume/fresh_and_resume"
        root = tempfile.mkdtemp()
        good = os.path.join(root, "good.log")
        with open(good, "w") as fh:
            fh.write(f"=== RUN   X\n--- PASS: {child} (1.1s)\n--- PASS: TestAllocateStorageProductionEntryFreshAndResume (1.1s)\n")
        cmd_verify_child(ns(log=good))
        skipped = os.path.join(root, "skip.log")
        with open(skipped, "w") as fh:
            fh.write(f"--- SKIP: {child} (0.00s)\n")
        with self.assertRaises(SystemExit):
            cmd_verify_child(ns(log=skipped))
        double = os.path.join(root, "double.log")
        with open(double, "w") as fh:
            fh.write(f"--- PASS: {child} (1s)\n--- PASS: {child} (1s)\n")
        with self.assertRaises(SystemExit):
            cmd_verify_child(ns(log=double))

    def test_status_state_never_success_without_verified_child(self):
        root = tempfile.mkdtemp()
        missing = os.path.join(root, "none.log")
        self.assertEqual(subprocess.run(
            [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "production_entry_gate.py"),
             "status-state", "--log", missing], capture_output=True, text=True).stdout.strip(), "failure")


if __name__ == "__main__":
    unittest.main()

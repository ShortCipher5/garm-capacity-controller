import argparse
import errno
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import from_release as adapter


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def synthetic_elf(role):
    # Structural fixtures only: enough bytes to exercise identity refusal.
    # These are deliberately not runnable executables.
    head = bytearray(64)
    head[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", head, 16, 3, 62, 1)
    return bytes(head) + bytes([role]) * 16


@unittest.skipUnless(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux amd64 only")
class ReleaseTest(unittest.TestCase):
    source = "9" * 40

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir(mode=0o700)
        self.lockpath = self.root / "reviewed.json"
        self.data = {role: synthetic_elf(i + 1) for i, role in enumerate(adapter.ROLES)}
        for role, data in self.data.items():
            self.write_artifact(role, data)
        self.lock = {
            "schema": "writer-custodian-release-lock/v1",
            "source_commit": self.source,
            "platform": adapter.PLATFORM,
            "roles": {role: {"sha256": sha(data), "bytes": len(data)} for role, data in self.data.items()},
        }

    def write_artifact(self, role, data):
        path = self.artifacts / role
        path.write_bytes(data)
        path.chmod(0o555)

    def args(self, run=True, raw=None):
        if raw is None:
            raw = json.dumps(self.lock).encode()
        self.lockpath.write_bytes(raw)
        return argparse.Namespace(source=self.source, lock=str(self.lockpath),
                                  lock_sha256=sha(raw), artifacts=str(self.artifacts), run=run)

    def test_verified_inputs_no_execution_or_installed_claim(self):
        with mock.patch.object(adapter, "execute_rehearsal") as execute:
            record = adapter.operation(self.args(run=False))
        execute.assert_not_called()
        self.assertTrue(record["artifact_pins_verified"])
        self.assertIsNone(record["synthetic_rehearsal"])
        for key in ("same_schema_forward_image_qualified", "installed_topology_qualified", "deployment_authorized"):
            self.assertIs(record[key], False)

    def test_exact_source_and_independent_lock_pins_are_enforced_before_exec(self):
        for unmatched in ("lock_sha256", "source"):
            with self.subTest(unmatched=unmatched), mock.patch.object(adapter, "execute_rehearsal") as execute:
                args = self.args()
                setattr(args, unmatched, "1" * len(getattr(args, unmatched)))
                with self.assertRaises(adapter.Refused):
                    adapter.operation(args)
                execute.assert_not_called()

    def test_swapped_roles_refused_before_exec_even_at_same_size(self):
        first, second = adapter.ROLES[:2]
        (self.artifacts / first).rename(self.artifacts / "replace")
        (self.artifacts / second).rename(self.artifacts / first)
        (self.artifacts / "replace").rename(self.artifacts / second)
        with mock.patch.object(adapter, "execute_rehearsal") as execute:
            with self.assertRaisesRegex(adapter.Refused, "independent role pin"):
                adapter.operation(self.args())
            execute.assert_not_called()

    def test_path_replacement_after_validation_does_not_change_held_bytes(self):
        first, second = adapter.ROLES[:2]
        with adapter.sealed_release(str(self.artifacts), self.lock) as held:
            (self.artifacts / first).unlink()
            self.write_artifact(first, self.data[second])
            self.assertEqual(os.pread(held[first], 256, 0), self.data[first])
            self.assertEqual(fcntl.fcntl(held[first], fcntl.F_GET_SEALS), adapter.SEALS)
            # No write-capable open description for the adapter survives.
            self.assertEqual(fcntl.fcntl(held[first], fcntl.F_GETFL) & os.O_ACCMODE, os.O_RDONLY)
            with self.assertRaises(OSError) as ex:
                # Even an independent re-open with write access cannot alter bytes.
                attempt = os.open("/proc/self/fd/" + str(held[first]), os.O_RDWR)
                try:
                    os.pwrite(attempt, b"x", 0)
                finally:
                    os.close(attempt)
            self.assertIn(ex.exception.errno, (errno.EPERM, errno.EACCES))
        with self.assertRaisesRegex(adapter.Refused, "independent role pin"):
            adapter.operation(self.args(run=False))

    def test_wrong_format_with_matching_hash_refused(self):
        role = adapter.ROLES[0]
        bad = b"?" * len(self.data[role])
        (self.artifacts / role).unlink()
        self.write_artifact(role, bad)
        self.lock["roles"][role] = {"sha256": sha(bad), "bytes": len(bad)}
        with self.assertRaisesRegex(adapter.Refused, "executable-format"):
            adapter.operation(self.args(run=False))

    def test_ancestors_and_sources_never_follow_symlinks_or_hardlinks(self):
        alias = self.root / "alias"
        alias.symlink_to(self.artifacts, target_is_directory=True)
        args = self.args(run=False)
        args.artifacts = str(alias)
        with self.assertRaises(OSError):
            adapter.operation(args)
        first = self.artifacts / adapter.ROLES[0]
        old = self.artifacts / "original"
        first.rename(old)
        first.symlink_to(old)
        with self.assertRaises(OSError):
            adapter.operation(self.args(run=False))
        first.unlink()
        first.hardlink_to(old)
        with self.assertRaisesRegex(adapter.Refused, "owned regular input"):
            adapter.operation(self.args(run=False))

    def test_duplicate_lock_fields_and_duplicate_role_pins_refused(self):
        raw = b'{"schema":"duplicate","schema":"writer-custodian-release-lock/v1"}'
        with self.assertRaisesRegex(adapter.Refused, "duplicate"):
            adapter.operation(self.args(run=False, raw=raw))
        first, second = adapter.ROLES[:2]
        self.lock["roles"][first] = self.lock["roles"][second]
        with self.assertRaisesRegex(adapter.Refused, "share bytes"):
            adapter.operation(self.args(run=False))

    def test_result_requires_exact_reviewed_harness_claims(self):
        actual = json.loads(json.dumps(adapter.EXPECTED_RESULT))
        self.assertIs(adapter.reviewed_rehearsal_result(json.dumps(actual).encode()), adapter.EXPECTED_RESULT)
        for field in ("passed", "not_proven"):
            for variant in (list(reversed(actual[field])), actual[field][1:] + actual[field][:1],
                            ["unreviewed observer result"] + actual[field][1:]):
                with self.subTest(field=field, variant=variant):
                    untrusted = {**actual, field: variant}
                    with self.assertRaisesRegex(adapter.Refused, "differs from the reviewed claims"):
                        adapter.reviewed_rehearsal_result(json.dumps(untrusted).encode())
        declared = Path(__file__).with_name("main_linux.go").read_text()
        tail = declared.split('}{"synthetic-loopback-distinct-processes",', 1)[1].split('check(json.NewEncoder', 1)[0]
        passed, not_proven = (re.findall('"([^"]+)"', block) for block in tail.split('[]string{')[1:3])
        self.assertEqual(passed, actual["passed"])
        self.assertEqual(not_proven, actual["not_proven"])

    def test_child_data_is_capped_before_completion_and_failures_emit_no_raw_diagnostics(self):
        command = ["/usr/bin/python3", "-I", "-c"]
        capture = adapter.bounded_result(command + ["import os; os.write(2,b'private-fixture-stderr'); os.write(1,b'known')"], timeout=4)
        self.assertEqual(capture, b"known")
        with self.assertRaisesRegex(adapter.Refused, "output budget"):
            adapter.bounded_result(command + ["import os; os.write(1, b'x' * 32768)"], timeout=4)
        with self.assertRaisesRegex(adapter.Refused, "reviewed limits"):
            adapter.bounded_result(command + ["import os,sys; os.write(1,b'not-settlement'); sys.exit(4)"], timeout=4)
        with self.assertRaisesRegex(adapter.Refused, "deadline"):
            adapter.bounded_result(command + ["import time; time.sleep(4)"], timeout=0.05)

    @unittest.skipUnless(os.environ.get("GARM_WRITER_RECOVERY_NAMESPACE_SMOKE") == "1",
                         "opt-in Linux rootless user/network + bubblewrap smoke")
    def test_exact_namespace_launch_does_not_accept_no_rehearsal_result(self):
        role = adapter.ROLES[0]
        raw = Path("/usr/bin/true").read_bytes()
        (self.artifacts / role).unlink()
        self.write_artifact(role, raw)
        with adapter.open_directory(str(self.artifacts)) as directory:
            fd = adapter.seal_role(directory, role, {"sha256": sha(raw), "bytes": len(raw)})
        held = {}
        try:
            # Each role gets a separate read cursor. The five known fixture
            # bytes themselves grant no release identity or scenario evidence.
            for name in adapter.ROLES:
                held[name] = os.open("/proc/self/fd/" + str(fd), os.O_RDONLY | os.O_CLOEXEC)
            with self.assertRaisesRegex(adapter.Refused, "did not emit bounded evidence"):
                adapter.execute_rehearsal(held)
        finally:
            os.close(fd)
            for item in held.values():
                os.close(item)

    def test_sealed_readonly_descriptor_launches_the_known_local_true_fixture(self):
        role = adapter.ROLES[0]
        src = Path("/usr/bin/true")
        path = self.artifacts / role
        path.unlink()
        shutil.copyfile(src, path)
        path.chmod(0o555)
        raw = src.read_bytes()
        entry = {"sha256": sha(raw), "bytes": len(raw)}
        with adapter.open_directory(str(self.artifacts)) as directory:
            fd = adapter.seal_role(directory, role, entry)
            try:
                # This is the distro's ordinary true, not a release role, not
                # bubblewrap, and not the synthetic GARM harness.
                proc = subprocess.run(["/proc/self/fd/" + str(fd)], pass_fds=(fd,),
                                      stdin=subprocess.DEVNULL, timeout=3, check=True)
                self.assertEqual(proc.returncode, 0)
            finally:
                os.close(fd)


if __name__ == "__main__":
    unittest.main()

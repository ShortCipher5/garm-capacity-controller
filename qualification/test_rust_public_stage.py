import fcntl
import hashlib
import io
import json
import os
import signal
import stat
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import rust_public_stage as stage


def packet():
    return [
        {"name": name, "size": 1, "sha256": "c" * 64, "source_url": stage.BASE + name,
         "name_custody_verified": False, "disposition": "untrusted-data-only"}
        for name, _ in stage.OBJECTS
    ]


class StagePolicyTests(unittest.TestCase):
    def test_packet_strict_subset_and_never_vouches_for_vendor(self):
        observed = stage._receipts(json.dumps(packet()).encode())
        self.assertEqual(tuple(rec.name for rec in observed), tuple(pair[0] for pair in stage.OBJECTS))
        self.assertTrue(all(not hasattr(rec, "authenticated") for rec in observed))
        for mutation in (
            {"name": "../replacement"}, {"size": True}, {"size": 1 << 31}, {"sha256": "0" * 64},
            {"source_url": "https://example.invalid"}, {"name_custody_verified": True}, {"disposition": "trusted"},
        ):
            values = packet()
            values[0].update(mutation)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                stage._receipts(json.dumps(values).encode())
        duplicate = json.dumps(packet()).encode().replace(b'"size": 1', b'"size": 1, "size": 1', 1)
        for raw in (duplicate, b"x" * 4097, b"[]", b""):
            with self.subTest(raw=raw[:12]), self.assertRaises(ValueError):
                stage._receipts(raw)

    def test_host_credentials_namespace_and_environment_fail_closed(self):
        def open_status(name, mode):
            self.assertEqual(mode, "rb")
            self.assertIn(name, {"/proc/self/uid_map", "/proc/self/gid_map"})
            return io.BytesIO(b"0 0 4294967295\n")

        with patch.multiple(stage.os, getresuid=Mock(return_value=(0, 0, 0)),
                            getresgid=Mock(return_value=(0, 0, 0))), patch(
                "rust_public_stage.open", side_effect=open_status, create=True) as source:
            with patch.dict(stage.os.environ, {"GITHUB_TOKEN": "synthetic-forbidden"}, clear=True):
                with self.assertRaises(ValueError):
                    stage._preflight(101234)
                source.assert_not_called()
            with patch.dict(stage.os.environ, {}, clear=True):
                with self.assertRaises(ValueError):
                    stage._preflight(1000)
                source.assert_not_called()
                stage._preflight(101234)
                source.side_effect = lambda *_: io.BytesIO(b"0 111111 1\n")
                with self.assertRaises(ValueError):
                    stage._preflight(101234)

    def test_stage_mount_evidence_must_be_exact_tmpfs_protections(self):
        flags = stat.S_IFDIR | 0o700
        mount = b"9 1 0:22 / /fixture rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n"
        details = SimpleNamespace(st_mode=flags, st_uid=0, st_gid=0)
        with patch.object(stage.os, "fstat", return_value=details), patch(
                "rust_public_stage.open", create=True) as proc:
            proc.side_effect = (io.BytesIO(b"mnt_id: 9\n"), io.BytesIO(mount))
            stage._stage_root(8)
            for wrong in (mount.replace(b"nodev,", b""), mount.replace(b"tmpfs", b"ext4"),
                          mount.replace(b"9 1", b"7 1")):
                proc.side_effect = (io.BytesIO(b"mnt_id: 9\n"), io.BytesIO(wrong))
                with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                    stage._stage_root(8)

    def test_interpreter_is_on_distinct_readonly_exec_mount_before_any_bytes(self):
        good = (b"11", b"erofs", frozenset({b"ro", b"nodev", b"nosuid"}))
        artifact = SimpleNamespace(
            st_size=123, st_mode=stat.S_IFREG | 0o755, st_uid=0, st_gid=0,
            st_dev=5, st_ino=31, st_nlink=1, st_mtime_ns=11, st_ctime_ns=12,
        )
        with patch.object(stage, "_mount", return_value=good) as mounts, patch.multiple(
                stage.os, fstat=Mock(return_value=artifact), pread=Mock(return_value=b"\x7fELF"),
        ), patch.object(stage, "_hash_file", return_value="c" * 64) as digests:
            deadline = time.monotonic() + 1
            for bad in ((b"9", *good[1:]), (*good[:2], frozenset({b"rw"})),
                        (*good[:2], frozenset({b"ro", b"noexec"}))):
                mounts.return_value = bad
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    stage._interpreter(17, "c" * 64, deadline, b"9")
                stage.os.pread.assert_not_called()
                digests.assert_not_called()
            mounts.return_value = good
            stage._interpreter(17, "c" * 64, deadline, b"9")
            digests.assert_called_once_with(17, artifact.st_size, deadline)

    def test_worker_drops_identity_and_unneeded_fds_before_fixed_isolated_exec(self):
        calls = []
        def record(name, result=None):
            def hook(*args):
                calls.append((name, args))
                return result
            return hook
        with patch.multiple(
                stage.os, dup2=record("dup2"), listdir=record("listdir", ["0","1","2","3","4","5","6","7","8"]),
                close=record("close"), fchdir=record("fchdir"),
                fstat=record("fstat", SimpleNamespace(st_dev=13, st_ino=17)), setgroups=record("groups"),
                setresgid=record("gid"), setresuid=record("uid"), getppid=record("getppid", 30),
                umask=record("umask"), set_inheritable=record("inherit"), execve=record("execve"),
        ), patch.object(stage, "_prctl", side_effect=record("prctl")), patch.object(
                stage.resource, "setrlimit", side_effect=record("limit")):
            stage._enter_child(30, 101234, 3, 4, 5, 6, 7)
        kinds = [label for label, _ in calls]
        self.assertEqual([args for label, args in calls if label == "close"], [(6,), (7,), (8,)])
        self.assertLess(kinds.index("groups"), kinds.index("gid"))
        self.assertLess(kinds.index("gid"), kinds.index("uid"))
        self.assertLess(kinds.index("uid"), kinds.index("execve"))
        self.assertIn(("prctl", (38, 1)), calls)
        self.assertIn(("limit", (stage.resource.RLIMIT_NPROC, (1, 1))), calls)
        descriptor, argv, environment = calls[-1][1]
        self.assertEqual((descriptor, argv[:5]), (3, ("python3", "-I", "-B", "-S", "-c")))
        self.assertEqual(environment, stage._CLEAN_ENV)
        self.assertEqual(argv[6:], ("4", "5", "101234", "13", "17"))
        self.assertIn(stage.COLLECTOR_SHA, argv[5])

    def test_pid_ready_without_correct_wait_status_refuses(self):
        poll = Mock()
        poll.poll.return_value = [(17, stage.select.POLLIN)]
        with patch.object(stage.select, "poll", return_value=poll), patch.object(
                stage.os, "waitpid", return_value=(0, 0)), patch.object(stage, "_kill_and_reap") as kill:
            with self.assertRaises(ValueError):
                stage._wait(33, 17, time.monotonic() + 1)
            kill.assert_called_once_with(33, 17)


class LinuxKernelFixtureTests(unittest.TestCase):
    def test_actual_memfd_seals_protect_source_and_reject_wrong_pin(self):
        raw = b"local synthetic source; never executed"
        with patch.object(stage, "COLLECTOR_BLOB_BYTES", len(raw)), patch.object(
                stage, "COLLECTOR_SHA", hashlib.sha256(raw).hexdigest()):
            with self.assertRaises(ValueError):
                stage._sealed_source(b"Q" + raw[1:])
            fd = stage._sealed_source(raw)
            self.addCleanup(os.close, fd)
            self.assertEqual(os.pread(fd, len(raw), 0), raw)
            self.assertEqual(fcntl.fcntl(fd, stage.F_GET_SEALS) & stage.SOURCE_SEALS, stage.SOURCE_SEALS)
            self.assertFalse(os.fstat(fd).st_mode & 0o111)
            with self.assertRaises(PermissionError):
                os.pwrite(fd, b"X", 0)

    def test_actual_pidfd_watchdog_terminates_only_original_synthetic_child(self):
        pid = os.fork()
        if pid == 0:
            signal.pause()
            os._exit(79)
        try:
            fd = os.pidfd_open(pid)
            self.addCleanup(os.close, fd)
            with self.assertRaises(ValueError):
                stage._wait(pid, fd, time.monotonic() + 0.07)
            with self.assertRaises(ChildProcessError):
                os.waitpid(pid, os.WNOHANG)
        finally:
            # WNOHANG reaps a dead child before touching its numeric PID.
            try:
                if os.waitpid(pid, os.WNOHANG)[0] == 0:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
            except ChildProcessError:
                pass

    def test_actual_pidfd_open_failure_fallback_kills_and_reaps_owned_child(self):
        pid = os.fork()
        if pid == 0:
            signal.pause()
            os._exit(77)
        try:
            stage._abort_unwatched_owned_child(pid)
            with self.assertRaises(ChildProcessError):
                os.waitpid(pid, os.WNOHANG)
        finally:
            try:
                if os.waitpid(pid, os.WNOHANG)[0] == 0:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
            except ChildProcessError:
                pass

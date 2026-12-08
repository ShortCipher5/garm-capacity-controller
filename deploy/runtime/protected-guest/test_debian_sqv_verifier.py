"""Fixtures for the private sqv call-plan/format boundary; no proof minted."""

import os
from pathlib import Path
import signal
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from unittest import TestCase

from debian_sqv_verifier import _bounded_transport, _parse_primary_lines, _sqv_arguments
from debian_suite_evidence import SignatureWindow


NOW = datetime(2026, 12, 3, 18, 45, 12, tzinfo=timezone.utc)
BEGIN = NOW - timedelta(hours=1)
WINDOW = SignatureWindow(NOW, BEGIN, NOW)
HOME_FDS = dict(keyring_fd=4, release_fd=5, cleartext_fd=6)


class SqvBoundaryTest(TestCase):
    def test_keeps_policy_and_certificate_times_explicit_and_distinct(self):
        args = _sqv_arguments(WINDOW, BEGIN, 2, **HOME_FDS)
        self.assertEqual(args, (
            "--time=2026-12-03T18:45:12Z", "--policy-as-of=2026-12-03T17:45:12Z",
            "--not-before=2026-12-03T17:45:12Z", "--not-after=2026-12-03T18:45:12Z",
            "--signatures=2", "--keyring=/proc/self/fd/4",
            "--output=/proc/self/fd/6", "--cleartext", "/proc/self/fd/5",
        ))

    def test_refuses_ambiguous_windows_and_descriptors(self):
        for window in (
            SignatureWindow(NOW, NOW, BEGIN),
            SignatureWindow(BEGIN, BEGIN, NOW),
            SignatureWindow(NOW.replace(tzinfo=None), BEGIN, NOW),
            SignatureWindow(NOW, BEGIN, NOW.replace(microsecond=1)),
            SignatureWindow(NOW, BEGIN.astimezone(timezone(timedelta(hours=1))), NOW),
        ):
            with self.subTest(window=window), self.assertRaises(ValueError):
                _sqv_arguments(window, BEGIN, 2, **HOME_FDS)
        for threshold in (0, 17, True):
            with self.subTest(threshold=threshold), self.assertRaises(ValueError):
                _sqv_arguments(WINDOW, BEGIN, threshold, **HOME_FDS)
        for other in (1, True, "5", 4, 2**31):
            with self.subTest(other=other), self.assertRaises(ValueError):
                _sqv_arguments(WINDOW, BEGIN, 2, keyring_fd=4, release_fd=other, cleartext_fd=6)

    def test_accepts_full_shared_signer_limit(self):
        data = b"".join(f"{i:040X}\n".encode("ascii") for i in range(1, 17))
        self.assertEqual(len(_parse_primary_lines(data)), 16)
        self.assertIn("--signatures=16", _sqv_arguments(WINDOW, BEGIN, 16, **HOME_FDS))

    def test_primary_stdout_is_exact_bounded_and_not_an_approval(self):
        a, b = b"A" * 40 + b"\n", b"B" * 40 + b"\n"
        self.assertEqual(_parse_primary_lines(a + b), ("A" * 40, "B" * 40))
        for raw in (
            b"", a + a, b + a, a[:-1], a[:-1] + b"\r\n", b"\n" + a,
            b"a" * 40 + b"\n", b"0" * 40 + b"\n", a + b"diagnostic\n",
            a * 17, bytearray(a),
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                _parse_primary_lines(raw)


class SqvTransportTest(TestCase):
    def run_fixture(self, tail, seconds=4):
        def command(fd):
            script = (
                f"import os,time; w={fd}; "
                "os.write(w,b'payload'); os.write(1,b'A'*40+b'\\n'); " + tail
            )
            return (sys.executable, "-I", "-c", script)

        with tempfile.TemporaryDirectory() as cwd:
            return _bounded_transport(
                command, inherited_fds=(), cwd=cwd, environment={}, seconds=seconds,
            )

    def test_only_success_releases_bounded_transport_result(self):
        self.assertEqual(self.run_fixture("pass"), (b"payload", ("A" * 40,)))
        with self.assertRaisesRegex(ValueError, "no successful result"):
            self.run_fixture("raise SystemExit(7)")

    def test_all_stream_caps_discard_output(self):
        for tail in (
            "os.write(w,b'Z'*(2*1024*1024))",
            "os.write(1,b'Z'*656)",
            "os.write(2,b'Z'*8193)",
        ):
            with self.subTest(tail=tail), self.assertRaisesRegex(ValueError, "output limit"):
                self.run_fixture(tail)

    def test_child_that_closes_pipes_but_does_not_exit_has_same_deadline(self):
        with self.assertRaises(TimeoutError):
            self.run_fixture("os.close(w); os.close(1); os.close(2); time.sleep(8)", seconds=0.2)

    def test_ignoring_child_exit_is_refused_before_spawn(self):
        previous = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        try:
            with self.assertRaisesRegex(ValueError, "dedicated child reaper"):
                self.run_fixture("pass")
        finally:
            signal.signal(signal.SIGCHLD, previous)

    def test_finished_leader_does_not_leave_same_group_child(self):
        with tempfile.TemporaryDirectory() as cwd:
            pidfile = Path(cwd) / "pid"
            def command(fd):
                source = f"""
import os, time
from pathlib import Path
pid = os.fork()
if pid:
    Path('pid').write_text(str(pid))
    os.write({fd}, b'payload')
    os.write(1, b'A' * 40 + b'\\n')
    os._exit(0)
os.close({fd})
os.close(1)
os.close(2)
time.sleep(6)
os._exit(0)
"""
                return (sys.executable, "-I", "-c", source)

            payload, _ = _bounded_transport(command, inherited_fds=(), cwd=cwd,
                                             environment={}, seconds=4)
            self.assertEqual(payload, b"payload")
            child = int(pidfile.read_text())
            deadline = time.monotonic() + 1
            while True:
                try:
                    state = Path(f"/proc/{child}/stat").read_text().rsplit(")", 1)[1].split()[0]
                except FileNotFoundError:
                    break
                if state in ("Z", "X"):
                    break
                if time.monotonic() >= deadline:
                    # Clean the test child if the assertion fails.
                    os.kill(child, signal.SIGKILL)
                    self.fail("the verifier group left a running descendant")
                time.sleep(0.01)

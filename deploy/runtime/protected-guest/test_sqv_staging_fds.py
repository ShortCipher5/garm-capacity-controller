"""Tests create only temporary anonymous kernel descriptors; no child process."""
from contextlib import ExitStack
from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
import fcntl
import os
import time
import unittest
from unittest.mock import patch

import sqv_staging_fds as stage
from sqv_isolated_plan import (BWRAP_SHA256, MANIFEST_SHA256, PLATFORM,
                               ROOTFS_SHA256, compile_plan)
from sqv_owned_reader_drain import Drained, drain

FILES = tuple((path, path.encode("ascii")) for path in sorted(stage.FILES))


class UnsupportedTests(unittest.TestCase):
    def test_explicit_refusal_before_candidate_or_allocation(self):
        with (patch.object(stage, "_SUPPORTED", False),
              patch.object(stage, "read_candidate") as read,
              patch.object(stage.os, "memfd_create", create=True) as alloc):
            with self.assertRaisesRegex(RuntimeError, "unsupported"), stage.stage_candidate(
                b"archive", b"manifest", policy=b"x", keyring=b"x", envelope=b"x",
            ):
                self.fail("unexpected descriptor grant")
            read.assert_not_called()
            alloc.assert_not_called()


@unittest.skipUnless(stage._SUPPORTED, "Python runtime lacks required descriptor/seal APIs")
class FdTests(unittest.TestCase):
    def inputs(self, **overrides):
        return dict(policy=b"policy", keyring=b"keyring", envelope=b"envelope") | overrides

    def test_descriptor_contents_and_cleanup(self):
        with patch.object(stage, "read_candidate", return_value=FILES) as candidate:
            with stage.stage_candidate(b"archive", b"manifest", **self.inputs()) as t:
                candidate.assert_called_once_with(b"archive", b"manifest")
                self.assertEqual(tuple(path for path, _ in t.runtime_fds), tuple(path for path, _ in FILES))
                fd_expected = [(fd, body) for (_, fd), (_, body) in zip(t.runtime_fds, FILES)]
                fd_expected += [(t.policy_fd, b"policy"), (t.keyring_fd, b"keyring"), (t.envelope_fd, b"envelope")]
                fds = [fd for fd, _ in fd_expected] + [t.cleartext_reader_fd, t.cleartext_writer_fd]
                self.assertEqual(len(set(fds)), len(fds))
                self.assertTrue(all(not os.get_inheritable(fd) for fd in fds))
                for fd, body in fd_expected:
                    self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
                    self.assertEqual(os.read(fd, len(body) + 1), body)
                    self.assertEqual(fcntl.fcntl(fd, fcntl.F_GET_SEALS), stage._SEALS)
                    with self.assertRaises(OSError):
                        os.write(fd, b"x")
                    with self.assertRaises(OSError):
                        os.ftruncate(fd, 0)
                self.assertEqual(fcntl.fcntl(t.cleartext_writer_fd, fcntl.F_GETFL) & os.O_ACCMODE, os.O_WRONLY)
                self.assertEqual(fcntl.fcntl(t.cleartext_reader_fd, fcntl.F_GETFL) & os.O_ACCMODE, os.O_RDONLY)
                os.write(t.cleartext_writer_fd, b"out")
                self.assertEqual(os.read(t.cleartext_reader_fd, 3), b"out")
                # A borrowed FD cannot outlive the context. Only the test owns this duplicate.
                probe = os.dup(t.cleartext_reader_fd)
            try:
                for fd in fds:
                    with self.assertRaises(OSError):
                        os.fstat(fd)
                self.assertEqual(os.read(probe, 1), b"")
            finally:
                os.close(probe)

    def test_invalid_inputs_allocate_nothing(self):
        with patch.object(stage.os, "memfd_create") as alloc, patch.object(stage, "read_candidate") as read:
            for value in (None, b"", bytearray(b"x"), b"x" * (stage._MAX_POLICY + 1)):
                with self.assertRaises(ValueError), stage.stage_candidate(b"", b"", **self.inputs(policy=value)):
                    self.fail("unexpected descriptor grant")
            alloc.assert_not_called()
            read.assert_not_called()

    def test_short_writes_are_completed(self):
        write = os.write
        with patch.object(stage.os, "write", side_effect=lambda fd, body: write(fd, body[:1])):
            with stage._sealed(b"ab") as reader:
                self.assertEqual(os.read(reader, 5), b"ab")

    def test_partial_failures_do_not_leak(self):
        operations = (
            (stage.os, "write"),
            (stage.fcntl, "fcntl"),
            (stage.os, "open"),
            (stage.os, "pipe2"),
            (stage.os, "set_blocking"),
        )
        for module, attr in operations:
            with self.subTest(operation=attr):
                before = sorted(os.listdir("/proc/self/fd"))
                with patch.object(module, attr, side_effect=OSError("injected")):
                    with self.assertRaisesRegex(OSError, "injected"), stage._owned(FILES, **self.inputs()):
                        self.fail("unexpected descriptor grant")
                self.assertEqual(sorted(os.listdir("/proc/self/fd")), before)

    def test_caller_failure_still_closes(self):
        before = sorted(os.listdir("/proc/self/fd"))
        with self.assertRaisesRegex(RuntimeError, "caller"), stage._owned(FILES, **self.inputs()):
            raise RuntimeError("caller")
        self.assertEqual(sorted(os.listdir("/proc/self/fd")), before)

    def test_early_writer_close_observes_eof_without_closing_reused_number(self):
        replacement = None
        try:
            with stage._owned(FILES, **self.inputs()) as t:
                number = t.cleartext_writer_fd
                os.write(number, b"x")
                t.close_parent_writer()
                with self.assertRaisesRegex(ValueError, "writer is closed"):
                    _ = t.cleartext_writer_fd
                self.assertEqual(os.read(t.cleartext_reader_fd, 2), b"x")
                self.assertEqual(os.read(t.cleartext_reader_fd, 1), b"")
                source = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
                if source == number:
                    replacement = source
                else:
                    try:
                        replacement = os.dup2(source, number, inheritable=False)
                    finally:
                        os.close(source)
                t.close_parent_writer()
                os.fstat(replacement)
            os.fstat(replacement)
        finally:
            if replacement is not None:
                os.close(replacement)

    def test_public_borrowed_descriptors_are_immutable(self):
        with stage._owned(FILES, **self.inputs()) as t:
            for name in ("runtime_fds", "policy_fd", "keyring_fd", "envelope_fd", "cleartext_reader_fd"):
                with self.subTest(name=name), self.assertRaises(FrozenInstanceError):
                    setattr(t, name, 0)

    def test_whole_handoff_is_in_context_only_and_excludes_reader(self):
        with stage._owned(FILES, **self.inputs()) as t:
            handoff = t.borrow_handoff()
            self.assertEqual(handoff.runtime_fds, t.runtime_fds)
            expected = (*(fd for _, fd in t.runtime_fds), t.policy_fd,
                        t.keyring_fd, t.envelope_fd, t.cleartext_writer_fd)
            self.assertEqual(handoff.pass_fds, expected)
            self.assertNotIn(t.cleartext_reader_fd, handoff.pass_fds)
            with self.assertRaises(FrozenInstanceError):
                handoff.policy_fd = 0
            t.close_parent_writer()
            with self.assertRaisesRegex(ValueError, "writer is closed"):
                t.borrow_handoff()
            self.assertEqual(os.read(t.cleartext_reader_fd, 1), b"")
        with self.assertRaisesRegex(ValueError, "writer is closed"):
            t.borrow_handoff()

    def test_whole_handoff_refuses_after_normal_context_exit(self):
        with stage._owned(FILES, **self.inputs()) as t:
            self.assertIsInstance(t.borrow_handoff(), stage.Handoff)
        with self.assertRaisesRegex(ValueError, "writer is closed"):
            t.borrow_handoff()

    def test_staged_cleartext_is_compatible_with_plan_and_bounded_drain(self):
        now = datetime(2026, 12, 3, tzinfo=timezone.utc)
        with stage._owned(FILES, **self.inputs()) as transport:
            handoff = transport.borrow_handoff()
            plan = compile_plan(
                platform=PLATFORM, helper_sha256=BWRAP_SHA256,
                manifest_sha256=MANIFEST_SHA256, archive_sha256=ROOTFS_SHA256,
                runtime_fds=dict(handoff.runtime_fds), policy_fd=handoff.policy_fd,
                keyring_fd=handoff.keyring_fd, envelope_fd=handoff.envelope_fd,
                cleartext_writer_fd=handoff.cleartext_writer_fd,
                reference_time=now, not_before=now, not_after=now,
                policy_as_of=now, threshold=1,
            )
            self.assertEqual(set(plan.pass_fds), set(handoff.pass_fds))
            self.assertNotIn(transport.cleartext_reader_fd, plan.pass_fds)
            self.assertFalse(os.get_blocking(transport.cleartext_reader_fd))
            self.assertTrue(os.get_blocking(handoff.cleartext_writer_fd))
            with self.assertRaises(BlockingIOError):
                os.read(transport.cleartext_reader_fd, 1)
            with ExitStack() as pipes:
                def pipe():
                    reader, writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
                    return (pipes.enter_context(os.fdopen(reader, "rb")),
                            pipes.enter_context(os.fdopen(writer, "wb")))

                stdout_reader, stdout_writer = pipe()
                stderr_reader, stderr_writer = pipe()
                os.write(handoff.cleartext_writer_fd, b"fixture cleartext")
                os.write(stdout_writer.fileno(), b"fixture signer")
                os.write(stderr_writer.fileno(), b"fixture diagnostics")
                stdout_writer.close()
                stderr_writer.close()
                transport.close_parent_writer()
                self.assertEqual(
                    drain(transport.cleartext_reader_fd, stdout_reader.fileno(),
                          stderr_reader.fileno(), deadline=time.monotonic() + 5),
                    Drained(b"fixture cleartext", b"fixture signer", b"fixture diagnostics"),
                )

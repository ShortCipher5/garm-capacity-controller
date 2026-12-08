"""Synthetic descriptor verification only. Never starts BWRAP or SQV."""
import errno
import fcntl
from hashlib import sha256
import os
import stat
import unittest
from unittest.mock import patch

import sqv_static_exec_fd as held
from test_sqv_static_helper import _LOAD, _STACK, static_fixture


def _borrow(raw=None, **kwargs):
    raw = static_fixture() if raw is None else raw
    return held.hold_reviewed_static_bwrap_exec_fd(
        raw, **({"expected_size": len(raw), "expected_sha256": sha256(raw).hexdigest()} | kwargs),
    )


class StaticExecFDTests(unittest.TestCase):
    def require_kernel(self):
        if not held._supported_runtime():
            self.skipTest("requires reviewed-platform declarations and basic Linux seals")
        try:
            fd = os.memfd_create("sqv-exec-mode-fixture", os.MFD_CLOEXEC | held._MFD_EXEC)
        except OSError as exc:
            if exc.errno in (errno.EINVAL, errno.ENOSYS, errno.EACCES, errno.EPERM):
                self.skipTest("kernel or policy does not permit explicit executable memfd")
            raise
        os.close(fd)

    def test_exact_static_bytes_and_mode_are_held_but_never_executed(self):
        self.require_kernel()
        raw = static_fixture()
        with _borrow(raw) as reader:
            fd = reader.borrow_exec_fd()
            meta = os.fstat(fd)
            self.assertEqual((reader.identity.device, reader.identity.inode, reader.identity.size),
                             (meta.st_dev, meta.st_ino, len(raw)))
            self.assertEqual(reader.identity.sha256, sha256(raw).hexdigest())
            self.assertFalse(os.get_inheritable(fd))
            self.assertEqual(stat.S_IMODE(meta.st_mode), 0o500)
            self.assertEqual(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE, os.O_RDONLY)
            self.assertEqual(fcntl.fcntl(fd, fcntl.F_GET_SEALS), held._required_seals())
            self.assertEqual(os.pread(fd, len(raw)+1, 0), raw)
            with self.assertRaises(OSError):
                os.write(fd, b"foreign")
            with self.assertRaises(OSError):
                os.fchmod(fd, 0o400)  # The existing execute bit cannot be removed.
            self.assertFalse(hasattr(reader, "executed"))
            self.assertFalse(hasattr(reader, "verified_cleartext"))
            self.assertEqual(reader.borrow_exec_fd(), fd)
        with self.assertRaisesRegex(ValueError, "custody expired"):
            reader.borrow_exec_fd()
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_refuses_wrong_pin_dynamic_layout_and_page_alias_before_allocation(self):
        overlapping_pages = static_fixture(segments=(
            _LOAD, _STACK, (1, 6, 512, 0x400200, 0, 0, 256, 4096),
        ))
        dynamic = static_fixture(segments=(_LOAD, _STACK, (3, 4, 256, 0x400100, 0, 32, 32, 8)))
        for raw, opts, want in (
            (static_fixture(), {"expected_sha256": "1" * 64}, "digest"),
            (dynamic, {}, "unsupported.*segment"),
            (overlapping_pages, {}, "pages overlap"),
        ):
            with self.subTest(want=want), patch.object(held.os, "memfd_create", create=True) as allocation:
                with self.assertRaisesRegex(ValueError, want), _borrow(raw, **opts):
                    self.fail("unreviewed candidate reached allocation")
                allocation.assert_not_called()

    def test_policy_denial_never_retries_with_other_exec_flags_or_ambient_file(self):
        with patch.object(held, "_supported_runtime", return_value=True), \
                patch.object(held.os, "memfd_create", side_effect=PermissionError(errno.EACCES, "refused")) as create, \
                patch.object(held.os, "open") as reopen:
            with self.assertRaises(PermissionError), _borrow():
                self.fail("disallowed executable memfd was accepted")
            create.assert_called_once_with("sqv-static-bwrap-exec",
                                           os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | held._MFD_EXEC)
            reopen.assert_not_called()

    def test_unavailable_execute_seal_closes_unpublished_writer(self):
        self.require_kernel()
        real_create, real_fcntl = os.memfd_create, fcntl.fcntl
        opened = []

        def capture(*args):
            fd = real_create(*args)
            opened.append(fd)
            return fd

        def refuse_execute_seal(fd, op, arg=0):
            if op == fcntl.F_ADD_SEALS:
                self.assertTrue(arg & held._F_SEAL_EXEC)
                raise OSError(errno.EINVAL, "execute seal unsupported")
            return real_fcntl(fd, op, arg)

        with patch.object(held.os, "memfd_create", side_effect=capture), \
                patch.object(held.fcntl, "fcntl", side_effect=refuse_execute_seal), \
                patch.object(held.os, "open") as reopen:
            with self.assertRaisesRegex(OSError, "execute seal unsupported"), _borrow():
                self.fail("unsealed descriptor was exported")
            reopen.assert_not_called()
        self.assertEqual(len(opened), 1)
        with self.assertRaises(OSError):
            os.fstat(opened[0])

    def test_actual_sealed_content_must_match_the_reviewed_input(self):
        self.require_kernel()
        with patch.object(held, "_fill", side_effect=lambda fd, raw: os.write(fd, b"x" * len(raw))):
            with self.assertRaisesRegex(OSError, "does not match review"), _borrow():
                self.fail("a different sealed image acquired a reviewed identity")

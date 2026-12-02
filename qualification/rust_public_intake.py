#!/usr/bin/env python3
"""Dormant fixed-input acquisition for independent Rust release review.

Only collect_public_rust_release makes requests. The standalone script is
inspection-only. Output is an unauthenticated byte inventory, never an
admission receipt. This module does not verify a release signature, install,
unpack, execute, resolve dependencies, sign, upload, or modify repository state.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import http.client
import json
import os
import re
import signal
import ssl
import stat
import sys
import threading
import unittest


ORIGIN = "static.rust-lang.org"
RELEASE_DATE = "2026-11-27"
DIST = "/dist/" + RELEASE_DATE + "/"
MANIFEST = "channel-rust-stable.toml"
BUNDLE = "rust-1.100.1-x86_64-unknown-linux-gnu.tar.xz"
TRUST_STORE = "/etc/ssl/certs/ca-certificates.crt"  # HTTPS transport, not Rust signer trust.
IDLE_SECONDS = 10
COLLECT_SECONDS = 180
BLOCK = 1 << 16
STARTED = ".rust-intake-started"
LENGTH = re.compile(r"[1-9][0-9]{0,9}\Z")


class IntakeRefused(Exception):
    """Fixed untrusted input was unavailable or could not be safely held."""


@dataclass(frozen=True)
class _Object:
    name: str
    minimum: int
    maximum: int
    prefix: bytes

    @property
    def path(self) -> str:
        return DIST + self.name


_ASC = b"-----BEGIN PGP SIGNATURE-----\n"
_OBJECTS = (
    _Object(MANIFEST, 128, 4 << 20, b'manifest-version = "2"\n'),
    _Object(MANIFEST + ".asc", len(_ASC) + 1, 8 << 10, _ASC),
    _Object(BUNDLE + ".asc", len(_ASC) + 1, 8 << 10, _ASC),
    _Object(BUNDLE, 1 << 20, 512 << 20, b"\xfd7zXZ\x00"),
)
MAX_TOTAL_BYTES = sum(obj.maximum for obj in _OBJECTS)


@dataclass(frozen=True)
class StageIdentity:
    """Coordinates from the reviewed outer launcher, not an authority token."""

    uid: int
    device: int
    inode: int


@dataclass(frozen=True)
class AcquiredBytes:
    # name is the intended destination leaf, NOT proof of its later identity.
    name: str
    source_url: str
    size: int
    sha256: str
    disposition: str = "untrusted-data-only"
    name_custody_verified: bool = False


def _require(value: bool) -> None:
    if not value:
        raise IntakeRefused("fixed Rust public input refused")


def _make_transport() -> http.client.HTTPSConnection:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=TRUST_STORE)
    return http.client.HTTPSConnection(ORIGIN, port=443, timeout=IDLE_SECONDS, context=context)


def _request(conn, obj: _Object):
    _require(obj in _OBJECTS)
    # No redirect processor, proxy, environment credential, cookie or
    # configurable request authority. Content-Encoding is never decoded.
    conn.request("GET", obj.path, headers={"Accept-Encoding": "identity", "Connection": "close"})
    return conn.getresponse()


def _length(response, obj: _Object) -> int:
    _require(response.status == 200 and response.version in (10, 11))
    headers = response.headers
    _require(not headers.get_all("Transfer-Encoding") and not headers.get_all("Content-Range"))
    encoding = headers.get_all("Content-Encoding") or []
    _require(encoding in ([], ["identity"]))
    values = headers.get_all("Content-Length") or []
    _require(len(values) == 1 and LENGTH.fullmatch(values[0]) is not None)
    size = int(values[0])
    _require(obj.minimum <= size <= obj.maximum)
    return size


def _copy_body(response, obj: _Object, sink) -> AcquiredBytes:
    total = _length(response, obj)
    remaining = total
    digest = hashlib.sha256()
    prefix = bytearray()
    while len(prefix) < len(obj.prefix):
        step = response.read1(len(obj.prefix) - len(prefix))
        _require(type(step) is bytes and 0 < len(step) <= len(obj.prefix) - len(prefix))
        prefix.extend(step)
    _require(prefix == obj.prefix)
    _require(sink.write(prefix) == len(prefix))
    digest.update(prefix)
    remaining -= len(prefix)
    while remaining:
        limit = min(remaining, BLOCK)
        step = response.read1(limit)
        _require(type(step) is bytes and 0 < len(step) <= limit)
        _require(sink.write(step) == len(step))
        digest.update(step)
        remaining -= len(step)
    # The HTTP body is framed by the validated Content-Length; we always close
    # the connection before any other request, and never consume a second frame.
    _require(response.read1(1) == b"")
    return AcquiredBytes(obj.name, "https://" + ORIGIN + obj.path, total, digest.hexdigest())


@contextmanager
def _timer():
    # Run in a dedicated fresh Linux process. Refuse rather than taking over
    # somebody else's signal/deadline. The enclosing hosted step must also
    # impose a wall cap for OS-level DNS/IO that may not return to Python.
    _require(sys.platform == "linux" and threading.current_thread() is threading.main_thread())
    _require(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0))
    _require(signal.SIGALRM not in signal.pthread_sigmask(signal.SIG_BLOCK, set()))

    def expired(_sig, _frame):
        raise IntakeRefused("fixed Rust public intake deadline")

    old = signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, COLLECT_SECONDS)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def _claim_stage(directory_fd: int, identity: StageIdentity) -> None:
    _require(
        type(identity) is StageIdentity and type(identity.uid) is int and identity.uid > 0
        and type(identity.device) is int and identity.device >= 0
        and type(identity.inode) is int and identity.inode > 0
    )
    _require(os.getresuid() == (identity.uid,) * 3)
    info = os.fstat(directory_fd)
    _require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700)
    _require((info.st_uid, info.st_dev, info.st_ino) == (identity.uid, identity.device, identity.inode))
    # Cooperating launches only. An untrusted same-UID process can ignore flock
    # and mutate names; the outer launcher MUST exclude such a process.
    fcntl.flock(directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    _require(os.listdir(directory_fd) == [])
    marker = os.open(
        STARTED, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600, dir_fd=directory_fd,
    )
    try:
        os.fsync(marker)
    finally:
        os.close(marker)
    # Never reuse even a failed attempt. A marker is not successful intake.
    os.fsync(directory_fd)


def _collect(directory_fd: int, connect) -> tuple[AcquiredBytes, ...]:
    results: list[AcquiredBytes] = []
    for obj in _OBJECTS:
        conn = connect()
        try:
            with _request(conn, obj) as response:
                _length(response, obj)
                fd = os.open(
                    obj.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600, dir_fd=directory_fd,
                )
                try:
                    with os.fdopen(os.dup(fd), "wb") as sink:
                        receipt = _copy_body(response, obj, sink)
                        sink.flush()
                    _require(os.fstat(fd).st_size == receipt.size)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                results.append(receipt)
        finally:
            conn.close()
    _require(len(results) == len(_OBJECTS) and sum(x.size for x in results) <= MAX_TOTAL_BYTES)
    os.fsync(directory_fd)
    # These are observations of bytes copied to the held descriptors, not proof
    # that a subsequent open by name reaches those bytes. Never delete leaves:
    # even a compare-then-unlink cannot safely clean an adversarial replacement.
    return tuple(results)


def collect_public_rust_release(stage_directory_fd: int, *, expected_stage: StageIdentity) -> tuple[AcquiredBytes, ...]:
    """Acquire bytes only within an externally reviewed, single-use stage.

    The launcher MUST supply a held directory FD and independently pinned
    device/inode/owner from a fresh private stage, with dedicated nonroot
    single-use UID. No untrusted step or non-cooperating process may share that
    UID or mount custody. The launcher MUST impose a separate hard wall clock
    timeout/kill on the whole process. The local timer alone cannot prove
    containment or interrupt arbitrary OS-level IO. An OS process isolation
    or timeout claim is not inferred from the caller's identity fields.

    A successful return observes bytes previously copied to the held files; it
    does not prove future name custody, release authenticity, or build approval.
    Before trust, a separate reviewer MUST independently pin/reopen the fresh
    stage by name, rehash the four named files, verify vendor signatures and
    verify the independently approved exact input policy. On any timeout or
    failure do not salvage or reuse the directory. The supervisor disposes of
    the whole isolated stage, not this helper. Do not accept partial files or
    the started marker as an intake receipt.
    """
    _require(sys.platform == "linux" and type(stage_directory_fd) is int and stage_directory_fd >= 3)
    try:
        # Re-open the held directory to obtain a distinct lock description.
        # No operator-controlled full path is looked up by the network process.
        fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                     dir_fd=stage_directory_fd)
        try:
            with _timer():
                _claim_stage(fd, expected_stage)
                return _collect(fd, _make_transport)
        finally:
            os.close(fd)
    except (OSError, http.client.HTTPException):
        raise IntakeRefused("fixed Rust public input unavailable") from None


def describe() -> dict:
    return {
        "status": "untrusted-data-only",
        "release_signature_checked": False,
        "approved_for_build": False,
        "name_custody_verified": False,
        "independent_named_rehash_required": True,
        "external_hard_wall_required": True,
        "dedicated_single_use_uid_required": True,
        "max_total_bytes": MAX_TOTAL_BYTES,
        "objects": [
            {"name": x.name, "url": "https://" + ORIGIN + x.path,
             "max_bytes": x.maximum}
            for x in _OBJECTS
        ],
    }


class GuardTests(unittest.TestCase):
    class Response:
        status, version = 200, 11

        def __init__(self, payload, extra=(), overrides=(), chunks=BLOCK):
            import io
            from email.message import Message
            self.data = io.BytesIO(payload)
            self.chunks = chunks
            self.headers = Message()
            for k, v in overrides or [("Content-Length", str(len(payload)))]:
                self.headers[k] = v
            for k, v in extra:
                self.headers[k] = v

        def read1(self, maximum):
            return self.data.read(min(maximum, self.chunks))

    def test_fixed_inputs_only_and_disclaims_trust(self):
        plan = describe()
        self.assertFalse(plan["release_signature_checked"])
        self.assertFalse(plan["approved_for_build"])
        self.assertFalse(plan["name_custody_verified"])
        for flag in ("independent_named_rehash_required", "external_hard_wall_required",
                     "dedicated_single_use_uid_required"):
            self.assertTrue(plan[flag])
        self.assertEqual([x["name"] for x in plan["objects"]], [MANIFEST, MANIFEST + ".asc", BUNDLE + ".asc", BUNDLE])
        self.assertTrue(all(x["url"].startswith("https://static.rust-lang.org/dist/2026-11-27/") for x in plan["objects"]))

    def test_request_does_not_use_redirect_or_credentials(self):
        from unittest.mock import Mock
        connection = Mock()
        marker = _request(connection, _OBJECTS[0])
        connection.request.assert_called_once_with("GET", DIST + MANIFEST, headers={"Accept-Encoding": "identity", "Connection": "close"})
        self.assertIs(marker, connection.getresponse.return_value)
        self.assertRaises(IntakeRefused, _request, connection, _Object("../different", 1, 100, b""))
        self.assertEqual(connection.request.call_count, 1)

    def test_opaque_digest_and_fragmented_prefix(self):
        import io
        payload = _ASC + b"example synthetic body; not a cryptographic signature\n"
        sink = io.BytesIO()
        result = _copy_body(self.Response(payload, chunks=2), _OBJECTS[1], sink)
        self.assertEqual(sink.getvalue(), payload)
        self.assertEqual(result.size, len(payload))
        self.assertEqual(result.sha256, hashlib.sha256(payload).hexdigest())
        self.assertEqual(result.disposition, "untrusted-data-only")
        self.assertFalse(result.name_custody_verified)

    def test_refuses_duplicate_oversized_encoding_and_partial_http(self):
        import io
        payload = _ASC + b"x"
        for extra, overrides in (
            ([("Content-Length", str(len(payload)))], []),
            ([], [("Content-Length", str(1 << 25))]),
            ([("Content-Encoding", "gzip")], []),
            ([("Transfer-Encoding", "chunked")], []),
            ([("Content-Range", "bytes 0-1/8")], []),
            ([], [("Content-Length", "0")]),
        ):
            with self.subTest(extra=extra, overrides=overrides):
                self.assertRaises(IntakeRefused, _copy_body, self.Response(payload, extra, overrides), _OBJECTS[1], io.BytesIO())
        redirect = self.Response(payload, [("Location", "https://static.rust-lang.org/other")])
        redirect.status = 302
        self.assertRaises(IntakeRefused, _copy_body, redirect, _OBJECTS[1], io.BytesIO())

    def test_refuses_wrong_envelope_short_overlong_and_broken_sink(self):
        import io
        from unittest.mock import Mock
        payload = _ASC + b"xyz"
        self.assertRaises(IntakeRefused, _copy_body, self.Response(payload.replace(b"PGP", b"XXX")), _OBJECTS[1], io.BytesIO())
        for declared in (len(payload) - 1, len(payload) + 1):
            response = self.Response(payload, overrides=[("Content-Length", str(declared))])
            self.assertRaises(IntakeRefused, _copy_body, response, _OBJECTS[1], io.BytesIO())
        self.assertRaises(IntakeRefused, _copy_body, self.Response(payload), _OBJECTS[1], Mock(write=lambda _: 0))

    def test_partial_stage_has_no_receipt_and_cannot_unlink(self):
        import io
        from types import SimpleNamespace
        from unittest.mock import MagicMock, patch

        manifest = _OBJECTS[0].prefix + b"x" * 150
        refused = self.Response(_ASC + b"x")
        refused.status = 302
        response, redirect = MagicMock(), MagicMock()
        response.__enter__.return_value = self.Response(manifest)
        redirect.__enter__.return_value = refused
        first, second = MagicMock(), MagicMock()
        first.getresponse.return_value = response
        second.getresponse.return_value = redirect
        with patch.multiple(
                os, open=MagicMock(return_value=12), close=MagicMock(), dup=MagicMock(return_value=13),
                fdopen=MagicMock(return_value=io.BytesIO()),
                fstat=MagicMock(return_value=SimpleNamespace(st_size=len(manifest))),
                fsync=MagicMock(), stat=MagicMock(), unlink=MagicMock(),
        ):
            conns = iter((first, second))
            self.assertRaises(IntakeRefused, _collect, 11, lambda: next(conns))
            os.open.assert_called_once()
            os.fsync.assert_called_once_with(12)
            os.stat.assert_not_called()
            os.unlink.assert_not_called()

    def test_stage_pin_and_single_use_marker_fail_closed(self):
        from types import SimpleNamespace
        from unittest.mock import MagicMock, patch

        uid, dev, inode, fd = 65532, 8, 55, 22
        right = StageIdentity(uid, dev, inode)
        info = SimpleNamespace(st_uid=uid, st_dev=dev, st_ino=inode, st_mode=stat.S_IFDIR | 0o700)
        with patch.multiple(
                os, getresuid=MagicMock(return_value=(uid,) * 3), fstat=MagicMock(return_value=info),
                listdir=MagicMock(return_value=[]), open=MagicMock(return_value=42), fsync=MagicMock(), close=MagicMock(),
        ), patch.object(fcntl, "flock") as lock:
            for bad in (StageIdentity(0, dev, inode), StageIdentity(uid, dev, inode + 1),
                        StageIdentity(uid + 1, dev, inode), StageIdentity(uid, dev + 1, inode)):
                self.assertRaises(IntakeRefused, _claim_stage, fd, bad)
            os.getresuid.return_value = uid, uid, 0
            self.assertRaises(IntakeRefused, _claim_stage, fd, right)
            os.getresuid.return_value = (uid,) * 3
            os.listdir.return_value = [STARTED]
            self.assertRaises(IntakeRefused, _claim_stage, fd, right)
            os.open.assert_not_called()
            os.listdir.return_value = []
            _claim_stage(fd, right)
            os.open.assert_called_once()
            self.assertEqual(os.open.call_args.args[0], STARTED)
            self.assertTrue(os.open.call_args.args[1] & os.O_EXCL)
            self.assertEqual(os.open.call_args.kwargs["dir_fd"], fd)
            os.close.assert_called_once_with(42)
            self.assertEqual([c.args[0] for c in os.fsync.call_args_list], [42, fd])
            self.assertEqual(lock.call_count, 2)  # attempted reuse and successful fresh claim

    def test_uncontrolled_stage_cannot_reach_network_entry(self):
        from contextlib import nullcontext
        from unittest.mock import MagicMock, patch

        with patch(__name__ + "._timer", return_value=nullcontext()), patch.multiple(
                os, open=MagicMock(return_value=22), close=MagicMock(),
        ), patch(__name__ + "._claim_stage", side_effect=IntakeRefused()), patch(__name__ + "._collect") as collect:
            self.assertRaises(IntakeRefused, collect_public_rust_release, 11, expected_stage=StageIdentity(65532, 8, 55))
            collect.assert_not_called()
            self.assertEqual(os.open.call_args.args[0], ".")
            self.assertEqual(os.open.call_args.kwargs["dir_fd"], 11)
            os.close.assert_called_once_with(22)

    def test_explicit_inspection_cli_cannot_fetch(self):
        from contextlib import redirect_stdout
        import io
        from unittest.mock import patch
        with patch(__name__ + ".collect_public_rust_release") as collect, redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--describe"]), 0)
            self.assertEqual(main(["fetch", "/tmp/elsewhere"]), 64)
            collect.assert_not_called()


def main(args) -> int:
    if args == ["--describe"]:
        print(json.dumps(describe(), sort_keys=True, separators=(",", ":")))
        return 0
    if args == ["--self-test"]:
        tests = unittest.defaultTestLoader.loadTestsFromTestCase(GuardTests)
        return 0 if unittest.TextTestRunner().run(tests).wasSuccessful() else 1
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

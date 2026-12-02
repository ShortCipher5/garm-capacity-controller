"""Join independently verified Rust signatures to one held compiler input.

Dormant offline build qualification only. This is not an OpenPGP verifier,
installer, fetcher, build, or approval issuer. The protected caller supplies
independently approved pins/time and a separately trusted, bounded verifier
that reports actual detached signature facts over the given open descriptors.
The public intake report and a release checksum are not signature evidence.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import hmac
import os
import re
import stat
import sys
import time
import tomllib
from typing import Protocol

from rust_public_intake import BUNDLE, MANIFEST, ORIGIN, RELEASE_DATE

TARGET = "x86_64-unknown-linux-gnu"
VERSION = "1.100.1"
ARCHIVE_URL = f"https://{ORIGIN}/dist/{RELEASE_DATE}/{BUNDLE}"
MAX_MANIFEST = 4 << 20
MAX_SIGNATURE = 8 << 10
MAX_ARCHIVE = 512 << 20
# Fixed bound on local work; the trusted executor must separately impose a
# hard wall on a verifier or IO that fails to return.
MAX_SECONDS = 120
SHA256 = re.compile(r"[0-9a-f]{64}")
SOURCE = re.compile(r"[0-9a-f]{40}")
FINGERPRINT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
XZ = b"\xfd7zXZ\x00"
ASC = b"-----BEGIN PGP SIGNATURE-----\n"
# Linux UAPI, also used by the intake supervisor. Some Python builds omit the
# symbolic names; missing kernel support is a refusal, not mutable fallback.
F_ADD_SEALS = 1033
F_GET_SEALS = 1034
F_SEAL_SEAL = 0x01
SEALS = F_SEAL_SEAL | 0x02 | 0x04 | 0x08  # SEAL | SHRINK | GROW | WRITE


class HandoffRefused(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class BytePin:
    size: int
    sha256: str


@dataclass(frozen=True, slots=True)
class Review:
    """Independent policy, not an intake report or supplied signature payload."""

    source_commit: str
    manifest: BytePin
    manifest_signature: BytePin
    archive: BytePin
    archive_signature: BytePin
    primary_fingerprint: str
    signing_fingerprint: str
    verification_epoch: int
    policy_epoch: int
    not_after_epoch: int


@dataclass(frozen=True, slots=True)
class SignatureFact:
    """Facts from protected verifier code; constructing this does not verify."""

    purpose: str
    message: BytePin
    signature: BytePin
    primary_fingerprint: str
    signing_fingerprint: str
    verification_epoch: int
    policy_epoch: int


class DetachedVerifier(Protocol):
    def __call__(
        self, purpose: str, message_fd: int, signature_fd: int, *,
        verification_epoch: int, policy_epoch: int, deadline: float,
    ) -> SignatureFact:
        """Require exactly one actually valid signature under independently
        authenticated key material, actual primary and signing keys, reviewed
        algorithms/certificate policy and the supplied exact times. All FDs
        are borrowed read-only; use pread, do not close or retain them.
        """


@dataclass(frozen=True, slots=True)
class HeldRustArchive:
    """Borrowed input for this scope only; not an installed toolchain/build."""

    fd: int
    pin: BytePin
    source_commit: str


def _need(ok):
    if not ok:
        raise HandoffRefused("fixed Rust release handoff refused")


def _matches(pat, value):
    return type(value) is str and pat.fullmatch(value) is not None and value.strip("0") != ""


def _pin(pin, minimum, maximum):
    _need(type(pin) is BytePin and type(pin.size) is int and minimum <= pin.size <= maximum
          and _matches(SHA256, pin.sha256))


def _policy(review, now):
    _need(type(review) is Review and _matches(SOURCE, review.source_commit)
          and _matches(FINGERPRINT, review.primary_fingerprint)
          and _matches(FINGERPRINT, review.signing_fingerprint))
    for epoch in (now, review.verification_epoch, review.policy_epoch, review.not_after_epoch):
        _need(type(epoch) is int and 0 < epoch < 1 << 63)
    _need(review.verification_epoch <= now < review.not_after_epoch
          and review.policy_epoch <= now)
    _pin(review.manifest, 128, MAX_MANIFEST)
    _pin(review.manifest_signature, len(ASC) + 1, MAX_SIGNATURE)
    _pin(review.archive, 1 << 20, MAX_ARCHIVE)
    _pin(review.archive_signature, len(ASC) + 1, MAX_SIGNATURE)


def _identity(fd):
    info = os.fstat(fd)
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_size, info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


def _custody(fd, expected):
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    _need(flags & os.O_ACCMODE == os.O_RDONLY and not flags & os.O_PATH)
    ident = _identity(fd)
    _need(stat.S_ISREG(ident[2]) and not ident[2] & 0o7000 and ident[5] == expected.size)
    # A sealed anonymous file has kernel-enforced inode immutability. Otherwise
    # require a read-only filesystem view and non-writable regular input from
    # the trusted caller's immutable store. Mount flags alone do not exclude a
    # writable alias on the same filesystem; its absence is a caller duty.
    try:
        sealed = ident[6] == 0 and fcntl.fcntl(fd, F_GET_SEALS) & SEALS == SEALS
    except OSError:
        sealed = False
    _need(sealed or (ident[6] == 1 and not ident[2] & 0o222
                     and os.fstatvfs(fd).f_flag & os.ST_RDONLY))
    return ident


def _measure(fd, pin, deadline):
    digest = hashlib.sha256()
    offset = 0
    while offset < pin.size:
        _need(time.monotonic() < deadline)
        part = os.pread(fd, min(256 << 10, pin.size - offset), offset)
        _need(bool(part))
        digest.update(part)
        offset += len(part)
    _need(os.pread(fd, 1, pin.size) == b"" and time.monotonic() < deadline
          and hmac.compare_digest(digest.hexdigest(), pin.sha256))


def _signature(verify, purpose, message_fd, signature_fd, message, signature, review, deadline):
    _need(os.pread(signature_fd, len(ASC), 0) == ASC and time.monotonic() < deadline)
    try:
        evidence = verify(purpose, message_fd, signature_fd, verification_epoch=review.verification_epoch,
                          policy_epoch=review.policy_epoch, deadline=deadline)
    except Exception:
        raise HandoffRefused("fixed Rust release signature refused") from None
    _need(type(evidence) is SignatureFact and time.monotonic() < deadline
          and type(evidence.purpose) is str and type(evidence.verification_epoch) is int
          and type(evidence.policy_epoch) is int and _matches(FINGERPRINT, evidence.primary_fingerprint)
          and _matches(FINGERPRINT, evidence.signing_fingerprint))
    _pin(evidence.message, 1, MAX_ARCHIVE)
    _pin(evidence.signature, len(ASC) + 1, MAX_SIGNATURE)
    _need(evidence == SignatureFact(purpose, message, signature, review.primary_fingerprint,
                                   review.signing_fingerprint, review.verification_epoch, review.policy_epoch))


def _manifest(held, review, deadline):
    # Parse only the exact measured and independently verified payload. The
    # archive spelling and host are fixed; never follow a manifest URL.
    raw = os.pread(held, review.manifest.size, 0)
    _need(len(raw) == review.manifest.size and time.monotonic() < deadline
          and hmac.compare_digest(hashlib.sha256(raw).hexdigest(), review.manifest.sha256))
    rows = tomllib.loads(raw.decode("utf-8"))
    package = rows["pkg"]["rust"]
    row = package["target"][TARGET]
    _need(rows["manifest-version"] == "2" and rows["date"] == RELEASE_DATE
          and type(package["version"]) is str and package["version"].split()[:1] == [VERSION]
          and package["git_commit_hash"] in (review.source_commit, review.source_commit + "\n")
          and row["available"] is True and row["xz_url"] == ARCHIVE_URL
          and row["xz_hash"] == review.archive.sha256
          and time.monotonic() < deadline)


@contextmanager
def hold_verified_rust_archive(
    *, manifest_fd: int, manifest_signature_fd: int, archive_fd: int,
    archive_signature_fd: int, review: Review, now_epoch: int, verify: DetachedVerifier,
):
    """Keep the exact signed archive open until the private consumer finishes.

    Supply trusted wall time for approval eligibility. Verification and
    crypto-policy epochs are independent pins, not read from artifact or local
    signature bytes. Inputs are opened first by the independently trusted
    caller on alias-free immutable storage (or sealed anonymous descriptors);
    this does not import the mutable #540 public intake directory directly.
    Supply a dedicated bounded verifier and an external deadline. The
    resulting archive FD is borrowed only inside this scope: use pread,
    do not close, retain, reopen by name, or treat it as permission to build.
    """
    start = time.monotonic()
    _need(sys.platform == "linux" and callable(verify))
    _policy(review, now_epoch)
    deadline = start + min(MAX_SECONDS, review.not_after_epoch - now_epoch)
    incoming = (manifest_fd, manifest_signature_fd, archive_fd, archive_signature_fd)
    _need(all(type(fd) is int and fd >= 3 for fd in incoming) and len(set(incoming)) == 4)
    pins = (review.manifest, review.manifest_signature, review.archive, review.archive_signature)
    with ExitStack() as stack:
        try:
            held = []
            for fd in incoming:
                dup = os.dup(fd)
                stack.callback(os.close, dup)
                held.append(dup)
            original = tuple(_custody(fd, pin) for fd, pin in zip(held, pins, strict=True))
            _need(len({ident[:2] for ident in original}) == 4)
            for fd, pin in zip(held, pins, strict=True):
                _measure(fd, pin, deadline)
            _signature(verify, "manifest", held[0], held[1], *pins[:2], review, deadline)
            _manifest(held[0], review, deadline)
            _need(os.pread(held[2], len(XZ), 0) == XZ)
            _signature(verify, "archive", held[2], held[3], *pins[2:], review, deadline)
            _need(tuple(_custody(fd, pin) for fd, pin in zip(held, pins, strict=True)) == original
                  and time.monotonic() < deadline)
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            raise HandoffRefused("fixed Rust release handoff refused") from None
        yield HeldRustArchive(held[2], review.archive, review.source_commit)

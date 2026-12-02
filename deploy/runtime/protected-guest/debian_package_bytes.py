"""Verify held .deb bytes against a separately reviewed Debian input set.

There is no CLI, acquisition, signature verifier, dependency resolver, or
installer here. Only a trusted in-process caller may supply the exact reviewed
lock digest, byte limits and complete AuthenticatedSuiteIndex records built
from independently verified inputs. These dataclasses do not confer authority:
do not decode them from user JSON, CI output, or a lock. This module checks all
and only the supplied, reviewed package inputs, not the completeness of a
dependency solution. A later materializer must use its own verified custody
and revalidate any reopened bytes; nothing below grants authority to install.
"""

from contextlib import ExitStack
from dataclasses import dataclass
import fcntl
import hashlib
import hmac
import os
import stat

from debian_index_compare import AuthenticatedSuiteIndex, MatchedPackageInput, match_package_inputs
from debian_input_lock import MAX_LOCK_BYTES, MAX_SIZE, SHA256, BytePin, decode_lock


_CHUNK_BYTES = 256 * 1024
_AR_MAGIC = b"!<arch>\n"


@dataclass(frozen=True, slots=True)
class HeldDebianPackage:
    """Exact reviewed archive-relative filename and already-held read-only fd.

    The name labels the supplied bytes, not a claim about any current pathname.
    Keep descriptor numbers stable until this call returns. The caller owns the
    originals and excludes external writers and untrusted mount custody.
    """

    filename: str
    fd: int


@dataclass(frozen=True, slots=True)
class ObservedDebianPackageBytes:
    """Evidence of a held byte read, not a lease, pathname or release approval."""

    matched: MatchedPackageInput
    measured: BytePin


def _need(condition, reason):
    if not condition:
        raise ValueError(reason)


def _identity(info):
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_size,
        info.st_mtime_ns, info.st_ctime_ns,
    )


def _measure_held(fd, expected: BytePin, before):
    digest = hashlib.sha256()
    offset = 0
    prefix = b""
    while offset < expected.size:
        data = os.pread(fd, min(_CHUNK_BYTES, expected.size - offset), offset)
        _need(bool(data), "held Debian package ended early")
        if offset < len(_AR_MAGIC):
            prefix += data[:len(_AR_MAGIC) - offset]
        digest.update(data)
        offset += len(data)
    _need(os.pread(fd, 1, offset) == b"", "held Debian package exceeded its exact extent")
    _need(_identity(os.fstat(fd)) == before, "held Debian package changed while checking bytes")
    _need(prefix == _AR_MAGIC, "expected Debian package archive envelope")
    measured = BytePin(digest.hexdigest(), offset)
    _need(hmac.compare_digest(measured.sha256, expected.sha256), "held Debian package digest mismatch")
    return measured


def observe_debian_package_bytes(
    lock_bytes: bytes, *, expected_lock_sha256: str,
    authenticated_indexes: tuple[AuthenticatedSuiteIndex, ...],
    held_packages: tuple[HeldDebianPackage, ...],
    max_package_bytes: int, max_total_bytes: int,
) -> tuple[ObservedDebianPackageBytes, ...]:
    """Observe a reviewed selection in lock order; refuse without partial output.

    Apply independent UTC freshness and signer policy before passing indexes
    (for example through build_suite_evidence with a real verifier). Caller
    limits are mandatory review inputs, not preferences from downloaded files.
    Observations bind bytes read from duplicated descriptors only. They do not
    prove directory custody, resolver completeness, or future file identity.
    """
    _need(
        type(expected_lock_sha256) is str and SHA256.fullmatch(expected_lock_sha256)
        and expected_lock_sha256 != "0" * 64
        and type(lock_bytes) is bytes and 0 < len(lock_bytes) <= MAX_LOCK_BYTES
        and hmac.compare_digest(hashlib.sha256(lock_bytes).hexdigest(), expected_lock_sha256),
        "independently reviewed Debian lock digest mismatch",
    )
    _need(
        type(max_package_bytes) is int and type(max_total_bytes) is int
        and len(_AR_MAGIC) <= max_package_bytes <= max_total_bytes <= MAX_SIZE,
        "independently reviewed Debian byte limits required",
    )
    lock = decode_lock(lock_bytes)
    wanted = {item.filename: item.payload for item in lock.packages}
    _need(len(wanted) == len(lock.packages), "ambiguous reviewed package filenames")
    _need(
        all(len(_AR_MAGIC) <= item.size <= max_package_bytes for item in wanted.values())
        and sum(item.size for item in wanted.values()) <= max_total_bytes,
        "reviewed Debian package byte limits exceeded",
    )
    matched = match_package_inputs(lock, authenticated_indexes)
    _need(
        type(held_packages) is tuple and len(held_packages) == len(wanted),
        "exact reviewed set of held Debian packages required",
    )
    supplied = {}
    handles = set()
    for held in held_packages:
        _need(
            type(held) is HeldDebianPackage and type(held.filename) is str
            and len(held.filename) <= 512 and held.filename in wanted
            and held.filename not in supplied and type(held.fd) is int
            and 3 <= held.fd <= (1 << 31) - 1 and held.fd not in handles,
            "unexpected, duplicate, or invalid held Debian package",
        )
        supplied[held.filename] = held.fd
        handles.add(held.fd)

    try:
        with ExitStack() as stack:
            files = []
            inodes = set()
            for item in matched:
                pin = item.package.payload
                fd = os.dup(supplied[item.package.filename])
                stack.callback(os.close, fd)
                info = os.fstat(fd)
                flags = fcntl.fcntl(fd, fcntl.F_GETFL)
                _need(
                    stat.S_ISREG(info.st_mode) and info.st_size == pin.size
                    and flags & os.O_ACCMODE == os.O_RDONLY
                    and not flags & getattr(os, "O_PATH", 0)
                    and (info.st_dev, info.st_ino) not in inodes,
                    "expected distinct read-only, exact-size Debian package file",
                )
                inodes.add((info.st_dev, info.st_ino))
                files.append((item, fd, _identity(info)))
            # No payload reads before every manifest, membership, budget, and
            # descriptor has passed. A failure never returns a partial result.
            result = tuple(ObservedDebianPackageBytes(
                item, _measure_held(fd, item.package.payload, before),
            ) for item, fd, before in files)
            _need(
                all(_identity(os.fstat(fd)) == before for _, fd, before in files),
                "held Debian package changed during the byte observation",
            )
            return result
    except OSError:
        raise ValueError("could not read held Debian package bytes") from None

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
import io
import lzma
import os
import re
import stat
import tarfile

from debian_index_compare import AuthenticatedSuiteIndex, MatchedPackageInput, match_package_inputs
from debian_input_lock import MAX_LOCK_BYTES, MAX_SIZE, SHA256, BytePin, decode_lock


_CHUNK_BYTES = 256 * 1024
_AR_MAGIC = b"!<arch>\n"
_CONTROL_ARCHIVE_MAX = 16 * 1024 * 1024
_CONTROL_TAR_MAX = 1024 * 1024
_CONTROL_FILE_MAX = 64 * 1024
_CONTROL_XZ_MEMORY = 32 * 1024 * 1024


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


def _verify_control(raw, package):
    """Check exact authenticated bytes, not a path or installed package."""
    offset = len(_AR_MAGIC)
    members = {}
    while offset < len(raw):
        header = bytes(raw[offset:offset + 60])
        _need(len(header) == 60 and header[58:] == b"`\n", "invalid Debian member header")
        name = header[:16].rstrip(b" ").removesuffix(b"/")
        size_field = header[48:58].rstrip(b" ")
        _need(re.fullmatch(rb"[0-9]{1,10}", size_field), "invalid Debian member size")
        end = offset + 60 + int(size_field)
        _need(end <= len(raw) and name not in members and len(members) < 3,
              "invalid or duplicate Debian member")
        members[name] = (offset + 60, end)
        offset = end + (end % 2)
        _need(offset == end or raw[end:offset] == b"\n", "invalid Debian member padding")
    names = tuple(members)
    _need(len(names) == 3 and names[:2] == (b"debian-binary", b"control.tar.xz") and
          names[2] in (b"data.tar", b"data.tar.xz", b"data.tar.gz", b"data.tar.zst", b"data.tar.bz2", b"data.tar.lzma"),
          "unsupported Debian archive layout")
    start, end = members[b"debian-binary"]
    _need(raw[start:end] == b"2.0\n", "unsupported Debian archive version")
    start, end = members[b"control.tar.xz"]
    try:
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=_CONTROL_XZ_MEMORY)
        clear = decoder.decompress(raw[start:end], max_length=_CONTROL_TAR_MAX + 1)
        _need(len(clear) <= _CONTROL_TAR_MAX and decoder.eof and not decoder.unused_data,
              "invalid or oversized Debian control XZ")
        _need(len(clear) % 512 == 0, "invalid Debian control tar extent")
        with tarfile.open(fileobj=io.BytesIO(clear), mode="r:") as archive:
            data = None
            for member in archive:
                if member.name.removeprefix("./") != "control":
                    continue
                _need(data is None and member.isreg() and 0 < member.size <= _CONTROL_FILE_MAX,
                      "invalid or duplicate Debian control file")
                stream = archive.extractfile(member)
                _need(stream is not None, "unreadable Debian control file")
                with stream:
                    data = stream.read(_CONTROL_FILE_MAX + 1)
                _need(len(data) == member.size, "invalid Debian control file extent")
            _need(len(clear) - archive.offset >= 1024 and not any(clear[archive.offset:]),
                  "invalid Debian control tar terminator")
    except (lzma.LZMAError, tarfile.TarError, EOFError):
        raise ValueError("invalid Debian control archive") from None
    _need(data is not None and b"\x00" not in data and b"\r" not in data, "missing or invalid Debian control file")
    fields = {}
    last = None
    for line in data.rstrip(b"\n").split(b"\n"):
        if line.startswith((b" ", b"\t")):
            _need(last is not None and last not in (b"package", b"version", b"architecture"),
                  "invalid Debian control continuation")
            continue
        key, separator, value = line.partition(b":")
        key = key.lower()
        _need(bool(separator) and re.fullmatch(rb"[a-z0-9][a-z0-9-]*", key) and key not in fields,
              "invalid or duplicate Debian control field")
        fields[key] = value.strip(b" \t")
        last = key
    _need(all(fields.get(key) == expected.encode("ascii") for key, expected in
              ((b"package", package.name), (b"version", package.version), (b"architecture", package.architecture))),
          "Debian control does not match reviewed package")


def _measure_held(fd, expected: BytePin, before, *, control_package=None):
    digest = hashlib.sha256()
    offset = 0
    prefix = b""
    retained = bytearray() if control_package is not None else None
    while offset < expected.size:
        data = os.pread(fd, min(_CHUNK_BYTES, expected.size - offset), offset)
        _need(bool(data), "held Debian package ended early")
        if offset < len(_AR_MAGIC):
            prefix += data[:len(_AR_MAGIC) - offset]
        digest.update(data)
        if retained is not None:
            retained.extend(data)
        offset += len(data)
    _need(os.pread(fd, 1, offset) == b"", "held Debian package exceeded its exact extent")
    _need(_identity(os.fstat(fd)) == before, "held Debian package changed while checking bytes")
    _need(prefix == _AR_MAGIC, "expected Debian package archive envelope")
    measured = BytePin(digest.hexdigest(), offset)
    _need(hmac.compare_digest(measured.sha256, expected.sha256), "held Debian package digest mismatch")
    if retained is not None:
        _verify_control(retained, control_package)
    return measured


def observe_debian_package_bytes(
    lock_bytes: bytes, *, expected_lock_sha256: str,
    authenticated_indexes: tuple[AuthenticatedSuiteIndex, ...],
    held_packages: tuple[HeldDebianPackage, ...],
    max_package_bytes: int, max_total_bytes: int, verify_control_xz: bool = False,
) -> tuple[ObservedDebianPackageBytes, ...]:
    """Observe a reviewed selection in lock order; refuse without partial output.

    Apply independent UTC freshness and signer policy before passing indexes
    (for example through build_suite_evidence with a real verifier). Caller
    limits are mandatory review inputs, not preferences from downloaded files.
    Observations bind bytes read from duplicated descriptors only. They do not
    prove directory custody, resolver completeness, or future file identity.
    The opt-in XZ profile checks exact Package/Version/Architecture from the
    same digest-verified bytes; it is not an installer or host-state proof.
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
    _need(type(verify_control_xz) is bool and (not verify_control_xz or
          all(item.size <= _CONTROL_ARCHIVE_MAX for item in wanted.values())),
          "invalid or oversized Debian control verification request")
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
                item, _measure_held(fd, item.package.payload, before,
                                    control_package=item.package if verify_control_xz else None),
            ) for item, fd, before in files)
            _need(
                all(_identity(os.fstat(fd)) == before for _, fd, before in files),
                "held Debian package changed during the byte observation",
            )
            return result
    except OSError:
        raise ValueError("could not read held Debian package bytes") from None

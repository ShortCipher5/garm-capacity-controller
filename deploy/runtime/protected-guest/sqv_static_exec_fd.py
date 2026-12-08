"""Stage an exact reviewed static Bubblewrap executable without starting it.

The result is a borrowed FD for a future trusted launcher, NOT evidence of
execution, isolation, successful exit, or verification. The deployment must
independently approve the exact artifact and its source/build provenance.
There is no PATH, installed helper, dynamic loader, or legacy memfd fallback.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import fcntl
from hashlib import sha256
import hmac
import os
import stat
import sys

from sqv_static_helper import _ELF, _MAX_BYTES, _PHDR, _PIN, _PT_LOAD, _validate_static_elf


# Linux v6.12 include/uapi/linux/{memfd,fcntl}.h, on the qualified amd64 ABI.
# Debian 13 CPython exposes basic seals but does not export these newer flags.
# Passing their exact UAPI values is not a legacy-kernel fallback: unsupported
# syscalls, seals, and a restrictive executable-memfd policy must all refuse.
_MFD_EXEC = 0x0010
_F_SEAL_EXEC = 0x0020
_F_SEAL_FUTURE_WRITE = 0x0010
_MODE = 0o500
_PAGE = 4096
_SEAL_NAMES = ("F_ADD_SEALS", "F_GET_SEALS", "F_SEAL_WRITE", "F_SEAL_GROW", "F_SEAL_SHRINK", "F_SEAL_SEAL")
_OS_NAMES = ("memfd_create", "MFD_CLOEXEC", "MFD_ALLOW_SEALING", "O_CLOEXEC", "O_PATH")


def _required_seals():
    return (
        fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        | _F_SEAL_EXEC | _F_SEAL_FUTURE_WRITE
    )


def _supported_runtime():
    return (
        sys.platform == "linux" and os.uname().machine == "x86_64" and os.sysconf("SC_PAGE_SIZE") == _PAGE
        and all(hasattr(os, name) for name in _OS_NAMES)
        and all(hasattr(fcntl, name) for name in _SEAL_NAMES)
    )


def _page_layout(raw):
    # The source validator checks non-overlapping byte intervals. Linux maps
    # whole pages, so separately mapped load permissions must not alias one
    # page even when the source byte intervals do not overlap.
    _, _, _, _, _, phoff, _, _, _, phentsize, phnum, _, _, _ = _ELF.unpack_from(raw)
    pages = []
    for i in range(phnum):
        kind, _, _, vaddr, _, _, memsz, _ = _PHDR.unpack_from(raw, phoff + i * phentsize)
        if kind == _PT_LOAD:
            pages.append((vaddr // _PAGE, (vaddr + memsz + _PAGE - 1) // _PAGE))
    ordered = sorted(pages)
    if any(end > start for (_, end), (start, _) in zip(ordered, ordered[1:])):
        raise ValueError("static helper load pages overlap")


@dataclass(frozen=True, slots=True)
class StaticBwrapDescriptorIdentity:
    """Held kernel inode and independently reviewed byte fingerprint."""

    device: int
    inode: int
    size: int
    sha256: str


class _BorrowScope:
    __slots__ = ("fd",)

    def __init__(self, fd):
        self.fd = fd

    def expire(self):
        self.fd = None


@dataclass(frozen=True, slots=True)
class HeldStaticBwrapDescriptor:
    identity: StaticBwrapDescriptorIdentity
    _scope: _BorrowScope

    def borrow_exec_fd(self) -> int:
        """Recheck the same read-only inode, mode, and seals within the scope.

        Trusted caller must use the descriptor synchronously and exclusively;
        do not retain, duplicate, move, reposition, close or share the FD.
        This check does not assert that an execution would be allowed.
        """
        fd = self._scope.fd
        if fd is None:
            raise ValueError("static helper custody expired")
        _check_descriptor(fd, self.identity)
        return fd


def _check_descriptor(fd, identity):
    info = os.fstat(fd)
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    if (
        not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != _MODE
        or info.st_uid != os.geteuid() or info.st_nlink != 0
        or (info.st_dev, info.st_ino, info.st_size) != (identity.device, identity.inode, identity.size)
        or flags & os.O_ACCMODE != os.O_RDONLY or flags & os.O_PATH
        or fcntl.fcntl(fd, fcntl.F_GETFD) != fcntl.FD_CLOEXEC
        or fcntl.fcntl(fd, fcntl.F_GET_SEALS) != _required_seals()
        or os.lseek(fd, 0, os.SEEK_CUR) != 0
    ):
        raise OSError("unexpected sealed static helper descriptor")


def _fill(fd, raw):
    view = memoryview(raw)
    while view:
        count = os.write(fd, view)
        if not 0 < count <= len(view):
            raise OSError("invalid static helper memfd write result")
        view = view[count:]


def _verify_sealed_bytes(fd, identity):
    digest = sha256()
    offset = 0
    while offset < identity.size:
        chunk = os.pread(fd, min(65536, identity.size - offset), offset)
        if not chunk:
            raise OSError("short read from sealed static helper descriptor")
        digest.update(chunk)
        offset += len(chunk)
    if os.pread(fd, 1, offset) or not hmac.compare_digest(digest.hexdigest(), identity.sha256):
        raise OSError("sealed static helper descriptor does not match review")


@contextmanager
def hold_reviewed_static_bwrap_exec_fd(raw, *, expected_size: int, expected_sha256: str):
    """Hold a sealed, executable-mode anonymous file for the exact reviewed bytes.

    The expected size/digest must come from independent deployment review,
    not be inferred from received bytes. No artifact is executed, no child is
    created, and an unavailable exec-mode memfd is never retried in a weaker
    or ambient mode. A trusted procfs is a required platform assumption.
    """
    if (
        type(raw) is not bytes or type(expected_size) is not int
        or not _ELF.size <= expected_size <= _MAX_BYTES or len(raw) != expected_size
        or type(expected_sha256) is not str or not _PIN.fullmatch(expected_sha256)
        or expected_sha256 == "0" * 64
        or not hmac.compare_digest(sha256(raw).hexdigest(), expected_sha256)
    ):
        raise ValueError("invalid independent static helper size or digest")
    _validate_static_elf(raw)
    _page_layout(raw)
    if not _supported_runtime():
        raise RuntimeError("static executable memfd custody unsupported on this runtime")
    with ExitStack() as holder:
        # Close and discard the writer before yielding a borrowed reader. The
        # file itself has no path selection and no set-ID or group/world mode.
        with ExitStack() as writer_scope:
            writer = os.memfd_create(
                "sqv-static-bwrap-exec", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | _MFD_EXEC,
            )
            writer_scope.callback(os.close, writer)
            _fill(writer, raw)
            os.fchmod(writer, _MODE)
            fcntl.fcntl(writer, fcntl.F_ADD_SEALS, _required_seals())
            info = os.fstat(writer)
            identity = StaticBwrapDescriptorIdentity(info.st_dev, info.st_ino, expected_size, expected_sha256)
            reader = os.open(f"/proc/self/fd/{writer}", os.O_RDONLY | os.O_CLOEXEC)
            holder.callback(os.close, reader)
            _check_descriptor(reader, identity)
            _verify_sealed_bytes(reader, identity)
        custody = _BorrowScope(reader)
        holder.callback(custody.expire)
        yield HeldStaticBwrapDescriptor(identity, custody)

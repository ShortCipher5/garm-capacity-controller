"""Linux-only transport custody; not trust, signature approval, or launch."""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import fcntl
import os
import stat

from assemble_sqv_verifier import FILES, MAX_PAYLOAD
from sqv_staging_archive import read_candidate

_MAX_POLICY = 1 << 20
_MAX_KEYRING = 8 << 20
_MAX_ENVELOPE = 16 << 20
_OS_REQUIRED = ("memfd_create", "pipe2", "set_blocking", "MFD_CLOEXEC", "MFD_ALLOW_SEALING", "O_CLOEXEC")
_FCNTL_REQUIRED = ("F_ADD_SEALS", "F_GET_SEALS", "F_SEAL_WRITE", "F_SEAL_GROW", "F_SEAL_SHRINK", "F_SEAL_SEAL")
_SUPPORTED = (all(hasattr(os, name) for name in _OS_REQUIRED)
              and all(hasattr(fcntl, name) for name in _FCNTL_REQUIRED))
_SEALS = (fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
          if _SUPPORTED else None)


def _require_runtime():
    if not _SUPPORTED:
        raise RuntimeError("verifier descriptor transport is unsupported on this Python runtime")


class _WriterCustody:
    __slots__ = ("_fd",)

    def __init__(self):
        self._fd = None

    def get(self):
        if self._fd is None:
            raise ValueError("cleartext writer is closed")
        return self._fd

    def close(self):
        closing, self._fd = self._fd, None
        if closing is not None:
            os.close(closing)


@dataclass(frozen=True, slots=True)
class Handoff:
    """Numbers borrowed for immediate use; not a lease and not ownership."""

    runtime_fds: tuple
    policy_fd: int
    keyring_fd: int
    envelope_fd: int
    cleartext_writer_fd: int

    @property
    def pass_fds(self):
        return (*(fd for _, fd in self.runtime_fds), self.policy_fd,
                self.keyring_fd, self.envelope_fd, self.cleartext_writer_fd)


@dataclass(frozen=True, slots=True)
class Transport:
    runtime_fds: tuple
    policy_fd: int
    keyring_fd: int
    envelope_fd: int
    cleartext_reader_fd: int
    _writer: _WriterCustody

    @property
    def cleartext_writer_fd(self):
        return self._writer.get()

    def borrow_handoff(self):
        """Get one complete snapshot while the owned writer is still open.

        Use synchronously inside the owning context, before parent-writer
        closure. Do not race closure, retain the snapshot for later use, or
        close its descriptors. Previously copied integers and snapshots do not
        become safe merely because this method can no longer return new ones.
        The supervisor's reader is intentionally not part of this handoff.
        """
        writer = self._writer.get()
        return Handoff(self.runtime_fds, self.policy_fd, self.keyring_fd,
                       self.envelope_fd, writer)

    def close_parent_writer(self):
        """Release the owned writer once, before waiting for EOF."""
        self._writer.close()


def _validate(raw, limit):
    if type(raw) is not bytes or not 0 < len(raw) <= limit:
        raise ValueError("invalid verifier transport input")


@contextmanager
def _sealed(raw):
    _require_runtime()
    writer = os.memfd_create("sqv-input", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    reader = None
    try:
        view = memoryview(raw)
        while view:
            n = os.write(writer, view)
            if not 0 < n <= len(view):
                raise OSError("invalid memfd write result")
            view = view[n:]
        fcntl.fcntl(writer, fcntl.F_ADD_SEALS, _SEALS)
        reader = os.open(f"/proc/self/fd/{writer}", os.O_RDONLY | os.O_CLOEXEC)
        a, b = os.fstat(writer), os.fstat(reader)
        if (not stat.S_ISREG(b.st_mode) or (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino)
                or b.st_size != len(raw)
                or fcntl.fcntl(reader, fcntl.F_GET_SEALS) != _SEALS
                or fcntl.fcntl(reader, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
                or os.lseek(reader, 0, os.SEEK_CUR) != 0):
            raise OSError("unexpected sealed input descriptor")
        closing, writer = writer, None
        os.close(closing)
        yield reader
    finally:
        try:
            if reader is not None:
                os.close(reader)
        finally:
            if writer is not None:
                os.close(writer)


@contextmanager
def _owned(files, policy, keyring, envelope):
    _require_runtime()
    # The staging archive reader supplies exactly this fixed file list.
    if tuple(path for path, _ in files) != tuple(sorted(FILES)):
        raise ValueError("unexpected verifier runtime inventory")
    for _, raw in files:
        _validate(raw, MAX_PAYLOAD)
    if sum(len(raw) for _, raw in files) > MAX_PAYLOAD:
        raise ValueError("verifier runtime payload exceeds limit")
    _validate(policy, _MAX_POLICY)
    _validate(keyring, _MAX_KEYRING)
    _validate(envelope, _MAX_ENVELOPE)
    with ExitStack() as stack:
        runtime = tuple((path, stack.enter_context(_sealed(raw))) for path, raw in files)
        inputs = tuple(stack.enter_context(_sealed(raw)) for raw in (policy, keyring, envelope))
        custody = _WriterCustody()
        reader = None
        def close_reader():
            if reader is not None:
                os.close(reader)
        stack.callback(close_reader)
        stack.callback(custody.close)
        reader, custody._fd = os.pipe2(os.O_CLOEXEC)
        # The bounded drain requires nonblocking reads; do not alter the
        # verifier's independently owned write endpoint or its backpressure.
        os.set_blocking(reader, False)
        yield Transport(runtime, *inputs, reader, custody)


@contextmanager
def stage_candidate(archive, manifest, *, policy, keyring, envelope):
    """Borrow per-call FDs until context exit; never close them or pass them on here.

    Runtime bytes must match the fixed candidate. Other inputs are only size-
    checked and sealed; this function does not authenticate them. Caller must
    provide trusted procfs and exclusive FD custody (including no concurrent
    reads/repositioning). No process is started and no output is interpreted.
    The cleartext reader is nonblocking and the child writer remains blocking.
    Release the parent writer through close_parent_writer after handoff and
    before waiting for EOF; do not close borrowed descriptors directly.
    """
    _require_runtime()
    _validate(policy, _MAX_POLICY)
    _validate(keyring, _MAX_KEYRING)
    _validate(envelope, _MAX_ENVELOPE)
    files = read_candidate(archive, manifest)
    with _owned(files, policy, keyring, envelope) as transport:
        yield transport

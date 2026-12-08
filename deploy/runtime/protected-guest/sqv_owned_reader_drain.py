"""Drain already owned, nonblocking verifier pipes without launching a child."""
from dataclasses import dataclass
import fcntl
import os
import selectors
import stat
import time

from debian_suite_evidence import MAX_INRELEASE

_STDOUT_LIMIT = 16 * 41
_STDERR_LIMIT = 8192


@dataclass(frozen=True, slots=True)
class Drained:
    cleartext: bytes
    stdout: bytes
    stderr: bytes


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("verifier output deadline")
    return left


def drain(cleartext_fd, stdout_fd, stderr_fd, *, deadline):
    """Return all channel bytes only after all three reach EOF before deadline.

    The caller exclusively owns these endpoints and must not close, replace,
    change flags, or read them concurrently. This call consumes stream bytes
    even on error but never closes an endpoint or changes its status flags.
    EOF establishes neither process exit nor signature authority.
    """
    if type(deadline) not in (int, float) or not -1e20 < deadline < 1e20:
        raise ValueError("finite absolute monotonic deadline required")
    fds = (cleartext_fd, stdout_fd, stderr_fd)
    if any(type(fd) is not int or not 3 <= fd < 1 << 31 for fd in fds) or len(set(fds)) != 3:
        raise ValueError("distinct verifier reader descriptors required")
    _remaining(deadline)
    identities = set()
    for fd in fds:
        meta = os.fstat(fd)
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        identity = (meta.st_dev, meta.st_ino)
        if (not stat.S_ISFIFO(meta.st_mode) or flags & os.O_ACCMODE != os.O_RDONLY
                or not flags & os.O_NONBLOCK or flags & getattr(os, "O_PATH", 0)
                or identity in identities):
            raise ValueError("distinct nonblocking read-only verifier pipes required")
        identities.add(identity)
    caps = dict(zip(fds, (MAX_INRELEASE, _STDOUT_LIMIT, _STDERR_LIMIT), strict=True))
    buffers = {fd: bytearray() for fd in fds}
    with selectors.DefaultSelector() as ready:
        for fd in fds:
            ready.register(fd, selectors.EVENT_READ)
        while ready.get_map():
            # Bound the poll interval even for a far-future absolute deadline.
            for event, _ in ready.select(min(_remaining(deadline), 1.0)):
                fd = event.fd
                _remaining(deadline)
                try:
                    block = os.read(fd, min(65536, caps[fd] - len(buffers[fd]) + 1))
                except (BlockingIOError, InterruptedError):
                    continue
                if not block:
                    ready.unregister(fd)
                elif len(buffers[fd]) + len(block) > caps[fd]:
                    raise ValueError("verifier output limit exceeded")
                else:
                    buffers[fd].extend(block)
    output = Drained(*(bytes(buffers[fd]) for fd in fds))
    _remaining(deadline)
    return output

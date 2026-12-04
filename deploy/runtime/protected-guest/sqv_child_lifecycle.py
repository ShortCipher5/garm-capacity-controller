"""Internal lifecycle for a directly owned verifier child.

Consumes exact staged output pipes and a direct child; does not launch or
supply an executable, process containment, site policy or signature proof.
The reviewed launcher remains responsible for held executable/FD custody,
no other reaper or SIGCHLD handler, and the outer process boundary.
"""
from contextlib import ExitStack
import os
import signal
import time

from sqv_owned_reader_drain import drain


class _ChildLost(RuntimeError):
    """The caller is not the sole reaper; no PID-based cleanup is safe."""


def _wait_own_child(child, deadline):
    """Check/reap exactly our unreaped direct child. Never turn ECHILD into 0."""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("verifier child exit deadline")
        try:
            pid, status = os.waitpid(child.pid, os.WNOHANG)
        except ChildProcessError as exc:
            raise _ChildLost("verifier child custody lost") from exc
        if pid == child.pid:
            child.returncode = os.waitstatus_to_exitcode(status)
            if time.monotonic() >= deadline:
                raise TimeoutError("verifier child exit deadline")
            return child.returncode
        time.sleep(min(remaining, 0.01))


def _abort_own_child(child):
    # No other in-process waiter is permitted. A direct unreaped child PID
    # cannot be reused; the launcher must separately bound all descendants.
    if child.returncode is not None:
        return
    try:
        os.kill(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    _wait_own_child(child, time.monotonic() + 1.0)


def _finish_owned_child(child, staged, *, deadline):
    """Consume one directly spawned child and its three original streams.

    Internal composition seam: the future reviewed launcher must call this
    immediately after spawning only while it owns the exact child and stage.
    This function does not select or execute anything and cannot construct
    signature authority or attest the inputs, process, or its descendants.
    """
    if child.returncode is not None:
        raise _ChildLost("verifier child already reaped")
    with ExitStack() as streams:
        try:
            streams.callback(child.stderr.close)
            streams.callback(child.stdout.close)
            staged.close_parent_writer()
            os.set_blocking(child.stdout.fileno(), False)
            os.set_blocking(child.stderr.fileno(), False)
            output = drain(staged.cleartext_reader_fd, child.stdout.fileno(), child.stderr.fileno(),
                           deadline=deadline)
            if _wait_own_child(child, deadline) != 0:
                raise RuntimeError("verifier child exited unsuccessfully")
            return output
        except _ChildLost:
            # Another waiter consumed the PID; never signal a recycled PID.
            raise
        except BaseException:
            _abort_own_child(child)
            raise

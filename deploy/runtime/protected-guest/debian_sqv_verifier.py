"""Private argument and stdout validation for the offline sqv adapter.

The private transport can run a caller-reviewed executable but cannot produce
verification proof. The eventual verifier must pin its runtime and policy.
"""

from datetime import datetime, timedelta
import os
import re
import selectors
import signal
import subprocess
import time

from debian_suite_evidence import MAX_INRELEASE, SignatureWindow


_MAX_SIGNERS = 16
_PRIMARY = re.compile(rb"[0-9A-F]{40}\n")


def _utc_second(value):
    if (type(value) is not datetime or value.utcoffset() != timedelta(0)
            or value.microsecond):
        raise ValueError("signature time is not a whole UTC second")
    return value.isoformat(timespec="seconds").removesuffix("+00:00") + "Z"


def _sqv_arguments(window, policy_as_of, threshold, *, keyring_fd, release_fd, cleartext_fd):
    """Describe argv only; plaintext goes to a held pipe, not to a disk file."""
    if type(window) is not SignatureWindow:
        raise ValueError("invalid signature time window")
    reference = _utc_second(window.reference_time)
    not_before = _utc_second(window.not_before)
    not_after = _utc_second(window.not_after)
    policy = _utc_second(policy_as_of)
    if not window.not_before <= window.not_after <= window.reference_time:
        raise ValueError("invalid signature time window")
    if type(threshold) is not int or not 1 <= threshold <= _MAX_SIGNERS:
        raise ValueError("invalid signature threshold")
    fds = (keyring_fd, release_fd, cleartext_fd)
    if any(type(fd) is not int or not 3 <= fd < 2**31 for fd in fds) or len(set(fds)) != 3:
        raise ValueError("invalid held signature arguments")
    return (
        f"--time={reference}", f"--policy-as-of={policy}",
        f"--not-before={not_before}", f"--not-after={not_after}",
        f"--signatures={threshold}", f"--keyring=/proc/self/fd/{keyring_fd}",
        f"--output=/proc/self/fd/{cleartext_fd}", "--cleartext", f"/proc/self/fd/{release_fd}",
    )


def _parse_primary_lines(stdout):
    """Validate machine stdout, not signer authority or process success."""
    if type(stdout) is not bytes or not 0 < len(stdout) <= _MAX_SIGNERS * 41:
        raise ValueError("invalid or oversized signature output")
    lines = stdout.splitlines(keepends=True)
    if any(not _PRIMARY.fullmatch(line) or line == b"0" * 40 + b"\n" for line in lines):
        raise ValueError("invalid signature fingerprint line")
    fingerprints = tuple(line[:-1].decode("ascii") for line in lines)
    if tuple(sorted(set(fingerprints))) != fingerprints:
        raise ValueError("duplicate or unordered signature fingerprints")
    return fingerprints

_DIAGNOSTIC_LIMIT = 8192


def _observe_exit(pid, deadline):
    """Observe termination without releasing the known group leader PID."""
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("signature verifier deadline")
        ready = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if ready is not None:
            return
        time.sleep(min(left, 0.01))


def _reap_group(proc):
    """Signal only while this group's original child remains unreaped."""
    try:
        os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        return proc.wait(timeout=2)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("signature verifier cleanup could not reap its child") from exc


def _bounded_transport(command, *, inherited_fds, cwd, environment, seconds):
    """Run only caller-reviewed commands. This conveys no signature authority.

    command gets the plaintext pipe writer FD; the final verifier must supply
    an independently selected pinned executable/runtime/policy and remain
    the sole reaper. Cleanup is limited to this process group. A blocked
    spawn needs an outer supervisor; this cannot interrupt Popen itself.
    """
    if type(seconds) not in (int, float) or not 0 < seconds <= 30:
        raise ValueError("invalid verifier timeout")
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise ValueError("signature verifier requires a dedicated child reaper")
    deadline = time.monotonic() + seconds
    reader, writer = os.pipe2(os.O_CLOEXEC)
    proc = None
    reap_started = False
    try:
        proc = subprocess.Popen(
            command(writer), cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
            pass_fds=(*inherited_fds, writer), start_new_session=True,
        )
        os.close(writer)
        writer = None
        caps = {reader: MAX_INRELEASE, proc.stdout.fileno(): _MAX_SIGNERS * 41,
                proc.stderr.fileno(): _DIAGNOSTIC_LIMIT}
        payload = {fd: bytearray() for fd in caps}
        with selectors.DefaultSelector() as active:
            for fd in caps:
                os.set_blocking(fd, False)
                active.register(fd, selectors.EVENT_READ)
            while active.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError("signature verifier deadline")
                for event, _ in active.select(left):
                    fd = event.fd
                    try:
                        block = os.read(fd, min(65536, caps[fd] - len(payload[fd]) + 1))
                    except BlockingIOError:
                        continue
                    if not block:
                        active.unregister(fd)
                    elif len(payload[fd]) + len(block) > caps[fd]:
                        raise ValueError("signature verifier output limit")
                    else:
                        payload[fd].extend(block)
        _observe_exit(proc.pid, deadline)
        reap_started = True
        status = _reap_group(proc)
        if time.monotonic() >= deadline:
            raise TimeoutError("signature verifier deadline")
        if status != 0 or not payload[reader]:
            raise ValueError("signature verifier produced no successful result")
        return bytes(payload[reader]), _parse_primary_lines(bytes(payload[proc.stdout.fileno()]))
    finally:
        os.close(reader)
        if writer is not None:
            os.close(writer)
        if proc is not None:
            proc.stdout.close()
            proc.stderr.close()
            if not reap_started:
                _reap_group(proc)

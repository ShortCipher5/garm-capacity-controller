#!/usr/bin/env python3
"""Disposable Debian guest evidence only, not a daemon startup or trust backend."""

import contextlib
import http.client
import json
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
import subprocess
import tempfile

_PACKAGE = "6.0.4-2+deb13u12"
_BINARY = Path("/usr/libexec/incus/incusd")
_BOOT = Path("/proc/sys/kernel/random/boot_id")
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}
_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)  # Linux socket UAPI.
_MAX_REPLY = 64 * 1024


def check(ok, why):
    if not ok:
        raise RuntimeError(why)


def output(*args):
    return subprocess.check_output(args, env=_ENV, text=True, timeout=5).strip()


def package_and_binary():
    for package in ("incus", "incus-base"):
        check(output("/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}|${Version}", package)
              == "ii |" + _PACKAGE, "expected exact installed Debian packages")
    owner = output("/usr/bin/dpkg-query", "-S", str(_BINARY))
    check(re.fullmatch(r"incus-base(?::[a-z0-9-]+)?: /usr/libexec/incus/incusd", owner),
          "expected packaged daemon executable")
    info = _BINARY.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & stat.S_IXUSR
          and not info.st_mode & 0o022, "expected protected packaged daemon executable")
    return info


def ordinary_units_stopped():
    for unit in ("incus.service", "incus.socket", "incus-startup.service"):
        check(output("/usr/bin/systemctl", "show", "-p", "ActiveState", "--value", unit) == "inactive",
              "ordinary guest Incus unit is not inactive")


def process_start(pid, binary):
    proc = Path("/proc", str(pid))
    check(os.path.samestat((proc / "exe").stat(), binary), "daemon did not execute the package binary")
    raw = (proc / "stat").read_text()
    fields = raw.rsplit(") ", maxsplit=1)[-1].split()
    check(raw.startswith(str(pid) + " (") and len(fields) > 19
          and fields[19].isdigit() and int(fields[19]) > 0, "invalid daemon process identity")
    return int(fields[19])


def kernel_peer(stream, pid):
    size = struct.calcsize("iII")
    peer = struct.unpack("iII", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size))
    check(pid > 1 and peer[0] == pid and peer[1:] == (0, 0), "direct listener is not the supervised root daemon")
    peerfd = stream.getsockopt(socket.SOL_SOCKET, _PEERPIDFD)
    try:
        fdinfo = Path("/proc/self/fdinfo", str(peerfd)).read_text()
        check(re.search(r"(?m)^Pid:\s+" + str(pid) + r"$", fdinfo), "peer pidfd does not match daemon")
        return peerfd
    except BaseException:
        os.close(peerfd)
        raise


def exited(peerfd):
    poller = select.poll()
    poller.register(peerfd, select.POLLIN)
    return bool(poller.poll(0))


@contextlib.contextmanager
def daemon(directory):
    # No stock DB, activation env or inherited listen FDs. This process owns
    # only the freshly created root. Child stdout/stderr are not evidence.
    proc = subprocess.Popen([str(_BINARY), "--group", "root"], env=dict(_ENV, INCUS_DIR=directory),
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, close_fds=True)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=4)
                raise RuntimeError("disposable daemon did not shut down cleanly") from None


def wait_ready(directory, proc):
    # The readiness CLI is not used as identity evidence; it only waits on
    # the exact path in the same newly-created root.
    with tempfile.TemporaryDirectory(prefix="incus-ready-", dir="/run") as config:
        subprocess.run(["/usr/bin/incus", "admin", "waitready", "--timeout", "18"],
                       env=dict(_ENV, HOME=config, INCUS_CONF=config,
                                INCUS_SOCKET=str(Path(directory, "unix.socket"))),
                       timeout=21, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    check(proc.poll() is None, "direct daemon exited before evidence")


@contextlib.contextmanager
def observation(directory, proc, binary):
    target = Path(directory, "unix.socket")
    before = target.lstat()
    check(stat.S_ISSOCK(before.st_mode) and before.st_uid == 0, "expected private daemon socket")
    start = process_start(proc.pid, binary)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(3)
        stream.connect(str(target))
        peerfd = kernel_peer(stream, proc.pid)
        try:
            check(not exited(peerfd), "daemon peer already exited")
            stream.sendall(b"GET /1.0 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
            with http.client.HTTPResponse(stream) as response:
                response.begin()
                check(response.status == 200 and not response.will_close, "expected bounded held API stream")
                raw = response.read(_MAX_REPLY + 1)
            check(len(raw) <= _MAX_REPLY, "oversized API identity")
            reply = json.loads(raw)
            metadata = reply.get("metadata", {})
            version = metadata.get("environment", {}).get("server_version")
            check(reply.get("type") == "sync" and metadata.get("auth") == "trusted" and version == "6.0.4",
                  "unexpected trusted Incus API identity")
            check(os.path.samestat(before, target.lstat()) and core_running(proc, peerfd, binary, start)
                  and os.path.samestat(_BINARY.lstat(), binary), "listener or daemon changed during observation")
            require_idle_stream(stream)
            yield stream, peerfd, (proc.pid, start)
        finally:
            os.close(peerfd)


def require_idle_stream(stream):
    # Timeout-mode sockets can pre-poll in CPython even with MSG_DONTWAIT.
    # Change the socket mode itself for this one peek, never consume data.
    timeout = stream.gettimeout()
    stream.setblocking(False)
    try:
        try:
            stream.recv(1, socket.MSG_PEEK)
        except BlockingIOError:
            return
        raise RuntimeError("expected live idle held API stream")
    finally:
        stream.settimeout(timeout)


def core_running(proc, peerfd, binary, start):
    return proc.poll() is None and not exited(peerfd) and process_start(proc.pid, binary) == start


def old_connection_closed(stream, peerfd):
    check(exited(peerfd), "old kernel peer did not exit")
    try:
        check(stream.recv(1) == b"", "old stream did not close")
    except ConnectionResetError:
        pass


def main():
    distro = Path("/etc/os-release").read_text().splitlines()
    check(os.geteuid() == 0 and "ID=debian" in distro and 'VERSION_ID="13"' in distro,
          "expected disposable root Debian 13 guest")
    ordinary_units_stopped()
    boot = _BOOT.read_text().strip()
    check(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot), "invalid boot identity")
    binary = package_and_binary()
    with tempfile.TemporaryDirectory(prefix="incus-direct-", dir="/run") as private:
        info = Path(private).lstat()
        check(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700, "expected new root-only state")
        directory = str(Path(private, "state"))
        Path(directory).mkdir(mode=0o700)
        # Preserve the old stream and pidfd across child replacement.
        with contextlib.ExitStack() as retained:
            with daemon(directory) as first:
                wait_ready(directory, first)
                old_stream, old_peerfd, original = retained.enter_context(observation(directory, first, binary))
            with daemon(directory) as replacement:
                wait_ready(directory, replacement)
                with observation(directory, replacement, binary) as (_, _, current):
                    check(current != original, "expected a fresh packaged daemon incarnation")
                    old_connection_closed(old_stream, old_peerfd)
        ordinary_units_stopped()
        check(_BOOT.read_text().strip() == boot and os.path.samestat(package_and_binary(), binary),
              "guest boot or package changed")
    print("direct-peer-matched-old-stream-closed-candidate-only", flush=True)


if __name__ == "__main__":
    main()

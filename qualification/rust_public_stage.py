"""Dormant supervisor for staging the exact reviewed Rust release collector.

Only for a separately qualified, disposable, secret-free Linux executor with
trusted root and operating system/runtime, a dedicated unused execution UID,
no third-party steps or ambient credentials (including metadata/network
credentials), and a root-only private tmpfs staging parent. Neither this file
nor an ordinary hosted runner proves those external facts. No CLI or workflow
is provided. No release signatures, installers, builds, or deployment.
"""

from dataclasses import dataclass
import ctypes
import errno
import fcntl
import hashlib
import hmac
import json
import os
import re
import resource
import select
import signal
import stat
import threading
import time
import uuid


COLLECTOR_SHA = "0e93a03ccb0274992b469df1947bff57c3f60c4532ac9a932cde6bbfa0b6dbb8"
COLLECTOR_BLOB_BYTES = 19182
WALL_SECONDS = 210
REAP_GRACE_SECONDS = 2
MAX_PACKET = 4096
HASH = re.compile(r"[0-9a-f]{64}")
BASE = "https://static.rust-lang.org/dist/2026-11-27/"
OBJECTS = (
    ("channel-rust-stable.toml", 4 << 20),
    ("channel-rust-stable.toml.asc", 8 << 10),
    ("rust-1.100.1-x86_64-unknown-linux-gnu.tar.xz.asc", 8 << 10),
    ("rust-1.100.1-x86_64-unknown-linux-gnu.tar.xz", 512 << 20),
)
MARKER = ".rust-intake-started"
_CLEAN_ENV = {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "HOME": "/nonexistent", "PATH": "/usr/bin:/bin"}
# Stable Linux UAPI constants; some supported Python builds omit the names.
# A kernel missing NOEXEC_SEAL fails at memfd_create, not a weaker fallback.
F_ADD_SEALS = 1033
F_GET_SEALS = 1034
MFD_NOEXEC_SEAL = 0x0008
SOURCE_SEALS = 0x002F  # EXEC | WRITE | GROW | SHRINK | SEAL

# Executes only after the kernel UID/GID drop and a fixed interpreter exec.
# Parent verifies exact collector bytes, then passes an immutable sealed memfd.
_WORKER_CODE = r'''
import hashlib,json,os,sys,types
source, directory, uid, device, inode = map(int,sys.argv[1:])
if os.getresuid() != (uid,)*3 or os.getresgid() != (uid,)*3 or os.getgroups():
    raise SystemExit(65)
with open("/proc/self/status", encoding="ascii") as status:
    flags=dict((k,v.strip()) for line in status if ":" in line for k,v in [line.split(":",1)])
if flags.get("NoNewPrivs") != "1" or any(not flags.get(k) or int(flags[k],16) for k in ("CapEff","CapPrm","CapAmb")):
    raise SystemExit(65)
raw=os.pread(source,19183,0)
os.close(source)
if len(raw)!=19182 or hashlib.sha256(raw).hexdigest()!="0e93a03ccb0274992b469df1947bff57c3f60c4532ac9a932cde6bbfa0b6dbb8":
    raise SystemExit(65)
mod=types.ModuleType("reviewed_rust_public_intake")
sys.modules[mod.__name__]=mod
exec(compile(raw,"reviewed_rust_public_intake.py","exec"),mod.__dict__)
result=mod.collect_public_rust_release(directory,expected_stage=mod.StageIdentity(uid,device,inode))
wire=json.dumps([{"name":x.name,"size":x.size,"sha256":x.sha256,"source_url":x.source_url,
                  "name_custody_verified":x.name_custody_verified,"disposition":x.disposition}
                 for x in result],sort_keys=True,separators=(",",":")).encode("ascii")
if len(wire)>4096 or os.write(1,wire)!=len(wire):
    raise SystemExit(65)
'''


@dataclass(frozen=True, slots=True)
class NamedPublicInput:
    name: str
    size: int
    sha256: str


@dataclass(frozen=True, slots=True)
class UntrustedRustStage:
    """Root-private relative stage name and measured bytes, not release approval."""

    name: str
    inputs: tuple[NamedPublicInput, ...]


def _need(ok):
    if not ok:
        raise ValueError("isolated Rust public-data stage refused")


def _hash_ok(x):
    return type(x) is str and HASH.fullmatch(x) and x != "0" * 64


def _mount(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
        ids = [line.split()[1] for line in stream if line.startswith(b"mnt_id:")]
    _need(len(ids) == 1 and ids[0].isdigit())
    with open("/proc/self/mountinfo", "rb") as stream:
        candidates = [line.split(b" - ", 1) for line in stream if line.startswith(ids[0] + b" ")]
    _need(len(candidates) == 1 and len(candidates[0]) == 2)
    mounted, source = (part.split() for part in candidates[0])
    _need(len(mounted) >= 6 and bool(source))
    return ids[0], source[0], frozenset(mounted[5].split(b","))


def _stage_root(fd):
    info = os.fstat(fd)
    _need(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
          and (info.st_uid, info.st_gid) == (0, 0))
    mount, filesystem, flags = _mount(fd)
    _need(filesystem == b"tmpfs" and b"ro" not in flags
          and {b"rw", b"nosuid", b"nodev", b"noexec"}.issubset(flags))
    return mount


def _preflight(uid):
    _need(type(uid) is int and 100000 <= uid < 1 << 31
          and os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0)
          and os.execve in os.supports_fd and hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal")
          and threading.active_count() == 1 and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
          and all(_CLEAN_ENV.get(key) == value for key, value in os.environ.items()))
    for name in ("uid_map", "gid_map"):
        with open("/proc/self/" + name, "rb") as stream:
            _need(stream.read(200).split() == [b"0", b"0", b"4294967295"])


def _unused_uid(uid, deadline):
    # Refuse any kernel-visible task with this UID/GID. The disposable-host
    # operator owns this exclusive reservation until the whole VM is discarded.
    # This scan is not an exclusion promise on an untrusted shared host.
    with os.scandir("/proc") as processes:
        for entry in processes:
            _need(time.monotonic() < deadline)
            if not entry.name.isascii() or not entry.name.isdecimal():
                continue
            try:
                with open(entry.path + "/status", "rb") as stream:
                    rows = [line.split()[1:] for line in stream if line.startswith((b"Uid:", b"Gid:"))]
            except FileNotFoundError:
                continue
            _need(len(rows) == 2 and all(len(r) == 4 for r in rows)
                  and all(uid not in tuple(map(int, r)) for r in rows))


def _sealed_source(source):
    _need(type(source) is bytes and len(source) == COLLECTOR_BLOB_BYTES
          and hmac.compare_digest(hashlib.sha256(source).hexdigest(), COLLECTOR_SHA))
    fd = os.memfd_create("reviewed-rust-collector", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL)
    try:
        _need(os.write(fd, source) == len(source))
        fcntl.fcntl(fd, F_ADD_SEALS, SOURCE_SEALS)
        _need(fcntl.fcntl(fd, F_GET_SEALS) & SOURCE_SEALS == SOURCE_SEALS)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _hash_file(fd, size, deadline):
    digest = hashlib.sha256()
    offset = 0
    while offset < size:
        _need(time.monotonic() < deadline)
        data = os.pread(fd, min(256 << 10, size - offset), offset)
        _need(bool(data))
        offset += len(data)
        digest.update(data)
    _need(os.pread(fd, 1, size) == b"" and time.monotonic() < deadline)
    return digest.hexdigest()


def _status(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_size,
            info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


def _interpreter(fd, pin, deadline, data_mount):
    mount, filesystem, flags = _mount(fd)
    _need(mount != data_mount and b"ro" in flags and b"rw" not in flags and b"noexec" not in flags)
    info = os.fstat(fd)
    _need(_hash_ok(pin) and stat.S_ISREG(info.st_mode) and (info.st_uid, info.st_gid) == (0, 0)
          and info.st_mode & 0o001 and not info.st_mode & 0o7022 and 0 < info.st_size <= 32 << 20
          and os.pread(fd, 4, 0) == b"\x7fELF")
    _need(hmac.compare_digest(_hash_file(fd, info.st_size, deadline), pin)
          and _status(os.fstat(fd)) == _status(info) and _mount(fd) == (mount, filesystem, flags))


def _prctl(operation, value):
    libc = ctypes.CDLL(None, use_errno=True)
    _need(libc.prctl(ctypes.c_int(operation), ctypes.c_ulong(value), ctypes.c_ulong(0),
                     ctypes.c_ulong(0), ctypes.c_ulong(0)) == 0)


def _enter_child(parent_pid, uid, python, source, directory, null, capture):
    # This child cannot execute code from the inherited Python process or
    # produce receipts unless all explicit bounds and credential changes pass.
    try:
        os.dup2(null, 0)
        os.dup2(capture, 1)
        os.dup2(null, 2)
        for name in os.listdir("/proc/self/fd"):
            fd = int(name)
            if fd > 2 and fd not in (python, source, directory):
                try:
                    os.close(fd)
                except OSError as exc:
                    if exc.errno != errno.EBADF:  # already closed directory enumerator
                        raise
        os.fchdir(directory)
        info = os.fstat(directory)
        os.setgroups([])
        os.setresgid(uid, uid, uid)
        os.setresuid(uid, uid, uid)
        _prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG, set *after* changing IDs.
        _need(os.getppid() == parent_pid)
        _prctl(38, 1)  # PR_SET_NO_NEW_PRIVS
        for key, cap in (
            (resource.RLIMIT_NPROC, 1), (resource.RLIMIT_NOFILE, 64), (resource.RLIMIT_CORE, 0),
            (resource.RLIMIT_FSIZE, 512 << 20), (resource.RLIMIT_AS, 256 << 20),
            (resource.RLIMIT_CPU, WALL_SECONDS),
        ):
            resource.setrlimit(key, (cap, cap))
        os.umask(0o077)
        os.set_inheritable(python, False)  # caller's original must not survive exec.
        os.set_inheritable(source, True)
        os.set_inheritable(directory, True)
        os.execve(python, (
            "python3", "-I", "-B", "-S", "-c", _WORKER_CODE, str(source), str(directory),
            str(uid), str(info.st_dev), str(info.st_ino),
        ), _CLEAN_ENV)
    except BaseException:
        os._exit(65)


def _wait(pid, pidfd, deadline):
    watch = select.poll()
    watch.register(pidfd, select.POLLIN)
    timeout = max(0, int((deadline - time.monotonic()) * 1000))
    if watch.poll(timeout) and time.monotonic() < deadline:
        observed, status = os.waitpid(pid, os.WNOHANG)
        if observed == pid:
            _need(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0)
            return
    _kill_and_reap(pid, pidfd)
    _need(False)


def _kill_and_reap(pid, pidfd):
    try:
        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
    except ProcessLookupError:
        pass
    watch = select.poll()
    watch.register(pidfd, select.POLLIN)
    if watch.poll(REAP_GRACE_SECONDS * 1000):
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass
    # An uninterruptible kernel task may delay reaping after SIGKILL; the
    # outer executor MUST destroy the entire isolated instance on failure.


def _abort_unwatched_owned_child(pid):
    # Single-threaded supervisor and SIGCHLD=SIG_DFL: our numeric child
    # cannot be re-used before this process reaps it. No receipt is issued.
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    until = time.monotonic() + REAP_GRACE_SECONDS
    while True:
        try:
            observed, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return
        remaining = until - time.monotonic()
        if observed == pid or remaining <= 0:
            return
        time.sleep(min(0.02, remaining))


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result)
        result[key] = value
    return result


def _receipts(wire):
    _need(type(wire) is bytes and 0 < len(wire) <= MAX_PACKET)
    value = json.loads(wire.decode("ascii"), object_pairs_hook=_pairs)
    _need(type(value) is list and len(value) == len(OBJECTS))
    result = []
    for observed, (name, limit) in zip(value, OBJECTS, strict=True):
        _need(type(observed) is dict and set(observed) ==
              {"name", "size", "sha256", "source_url", "name_custody_verified", "disposition"}
              and observed["name"] == name and observed["source_url"] == BASE + name
              and observed["name_custody_verified"] is False and observed["disposition"] == "untrusted-data-only"
              and type(observed["size"]) is int and 0 < observed["size"] <= limit
              and _hash_ok(observed["sha256"]))
        result.append(NamedPublicInput(name, observed["size"], observed["sha256"]))
    return tuple(result)


def _rehash(root, name, directory, uid, observed, deadline):
    named = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root)
    try:
        info = os.fstat(named)
        _need(_status(info) == _status(os.fstat(directory))
              and (info.st_uid, info.st_gid) == (uid, uid) and stat.S_IMODE(info.st_mode) == 0o700
              and set(os.listdir(named)) == {MARKER, *(r.name for r in observed)})
        marker = os.stat(MARKER, dir_fd=named, follow_symlinks=False)
        _need(stat.S_ISREG(marker.st_mode) and stat.S_IMODE(marker.st_mode) == 0o600
              and marker.st_size == 0 and marker.st_nlink == 1 and (marker.st_uid, marker.st_gid) == (uid, uid))
        for record in observed:
            leaf = os.open(record.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=named)
            try:
                before = os.fstat(leaf)
                _need(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
                      and before.st_nlink == 1 and (before.st_uid, before.st_gid) == (uid, uid)
                      and before.st_size == record.size)
                _need(hmac.compare_digest(_hash_file(leaf, before.st_size, deadline), record.sha256)
                      and _status(os.fstat(leaf)) == _status(before)
                      and _status(os.stat(record.name, dir_fd=named, follow_symlinks=False)) == _status(before))
            finally:
                os.close(leaf)
        _need(_status(os.fstat(named)) == _status(info))
    finally:
        os.close(named)


def stage_rust_public_data(
    collector_source: bytes, *, private_tmpfs_fd: int, approved_python_fd: int,
    approved_python_sha256: str, reserved_uid: int,
) -> UntrustedRustStage:
    """Run once on the independently approved disposable VM; refuse otherwise.

    The independent executor review supplies a root-only nodev/nosuid/noexec
    tmpfs descriptor for data ONLY. Separately it supplies the pinned Python
    ELF descriptor on the reviewed, distinct read-only, executable OS mount,
    and authenticates that OS and its dynamic libraries, interpreter stdlib,
    networking, and the reserved host UID/GID. The supervisor environment is
    empty or exactly clean. There must be no OS or metadata credentials, and
    the executor owner must kill/tear down
    the VM on failure. No assertion of OS trust is inferred from these inputs.
    On any failure there is no receipt: discard the whole stage/executor, do
    not unlink/salvage individual files. Successful output remains untrusted.
    """
    deadline = time.monotonic() + WALL_SECONDS
    _preflight(reserved_uid)
    _need(type(private_tmpfs_fd) is int and type(approved_python_fd) is int
          and private_tmpfs_fd >= 3 and approved_python_fd >= 3 and private_tmpfs_fd != approved_python_fd)
    data_mount = _stage_root(private_tmpfs_fd)
    _interpreter(approved_python_fd, approved_python_sha256, deadline, data_mount)
    _unused_uid(reserved_uid, deadline)
    from contextlib import ExitStack
    try:
        with ExitStack() as stack:
            def held(fd):
                stack.callback(os.close, fd)
                return fd
            source = held(_sealed_source(collector_source))
            # One permanently retained marker per explicitly reserved identity.
            lock = held(os.open(f".reserved-uid-{reserved_uid}", os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=private_tmpfs_fd))
            os.fsync(lock)
            name = "rust-intake-" + uuid.uuid4().hex
            os.mkdir(name, 0o700, dir_fd=private_tmpfs_fd)
            directory = held(os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                     dir_fd=private_tmpfs_fd))
            os.fchown(directory, reserved_uid, reserved_uid)
            os.fchmod(directory, 0o700)
            null = held(os.open("/dev/null", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC))
            endpoint = os.fstat(null)
            _need(stat.S_ISCHR(endpoint.st_mode) and (os.major(endpoint.st_rdev), os.minor(endpoint.st_rdev)) == (1, 3))
            receive, send = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
            held(receive)
            parent_pid = os.getpid()
            try:
                pid = os.fork()
                if not pid:
                    _enter_child(parent_pid, reserved_uid, approved_python_fd, source, directory, null, send)
            finally:
                os.close(send)
            try:
                pidfd = held(os.pidfd_open(pid))
            except (OSError, KeyboardInterrupt):
                _abort_unwatched_owned_child(pid)
                _need(False)
            try:
                _wait(pid, pidfd, deadline)
            except (KeyboardInterrupt, OSError):
                _kill_and_reap(pid, pidfd)
                raise
            _unused_uid(reserved_uid, deadline)
            wire = os.read(receive, MAX_PACKET + 1)
            _need(os.read(receive, 1) == b"")
            report = _receipts(wire)
            _rehash(private_tmpfs_fd, name, directory, reserved_uid, report, deadline)
            return UntrustedRustStage(name, report)
    except (OSError, UnicodeError, RecursionError):
        raise ValueError("isolated Rust public-data stage refused") from None

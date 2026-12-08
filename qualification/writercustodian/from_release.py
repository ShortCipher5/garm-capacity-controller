"""Check approved prebuilt executables, then optionally run the #554 fixture offline."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import selectors
import stat
import struct
import subprocess
import sys
import time

ROLES = ("writercustodian", "capacity-managed-writer", "capacity-writer-custodian",
         "garm-journal-init", "garm-journal-archive")
PLATFORM = "linux/amd64"
MAX_LOCK = 8192
MAX_BINARY = 64 * 1024**2
MAX_ALL = 160 * 1024**2
MAX_RESULT = 16 * 1024
EXPECTED_RESULT = {
    "fixture": "synthetic-loopback-distinct-processes",
    "passed": [
        'exact owned CLI genesis and held receipt',
        'dedicated mTLS role and custodian key pins',
        'pending original survives interrupted custodian reader',
        'unavailable custodian refuses without local fallback',
        'different original cannot commit',
        'separate inspection recovers exact committed custodian receipt after lost output',
        'real managed binary refuses stale same-inode controller restore',
        'reviewed successor matches independent reader; stock listener absent',
    ],
    "not_proven": [
        'separate administrators or backup domains',
        'positive installed stock topology or exclusive writer',
        'interruption inside SQLite COMMIT',
        'continuous lease or authorization for stock writes',
    ],
}
SEAL_NAMES = ("F_SEAL_WRITE", "F_SEAL_GROW", "F_SEAL_SHRINK", "F_SEAL_SEAL")
SEALS = sum(getattr(fcntl, name, 0) for name in SEAL_NAMES)
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
# Linux amd64 ifreq layout. This trusted source (not an input artifact)
# enables lo only after confirming a fresh namespace and its sole interface.
LOOPBACK_SETUP = r"""
import fcntl, os, socket, struct, sys
outside = sys.argv[1]
with open("/proc/net/dev", "r", encoding="ascii") as interfaces:
    lines = interfaces.read(4096).splitlines()
if os.readlink("/proc/self/ns/net") == outside or len(lines) != 3 or lines[2].split(":")[0].strip() != "lo":
    raise SystemExit("refuse loopback setup without its isolated namespace")
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
    request = struct.pack("=16sH22x", b"lo", 0)
    observed = fcntl.ioctl(control, 0x8913, request)  # SIOCGIFFLAGS
    flags, = struct.unpack_from("=H", observed, 16)
    if not flags & 8 or flags & 1:  # IFF_LOOPBACK and IFF_UP
        raise SystemExit("expected isolated loopback initially down")
    fcntl.ioctl(control, 0x8914, struct.pack("=16sH22x", b"lo", flags | 1))  # SIOCSIFFLAGS
"""
ISOLATED_RUN = r'''
# No artifact executes outside of the bwrap filesystem namespace.
/usr/bin/python3 -I -c "$7" "$1"
exec /usr/bin/bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts --unshare-cgroup-try \
    --uid 0 --gid 0 --die-with-parent --new-session --clearenv \
    --ro-bind /usr/lib /usr/lib --ro-bind /usr/lib64 /usr/lib64 \
    --symlink usr/lib /lib --symlink usr/lib64 /lib64 --dir /rehearsal \
    --perms 0555 --ro-bind-data "$2" /rehearsal/writercustodian \
    --perms 0555 --ro-bind-data "$3" /rehearsal/capacity-managed-writer \
    --perms 0555 --ro-bind-data "$4" /rehearsal/capacity-writer-custodian \
    --perms 0555 --ro-bind-data "$5" /rehearsal/garm-journal-init \
    --perms 0555 --ro-bind-data "$6" /rehearsal/garm-journal-archive \
    --tmpfs /run --proc /proc --dev /dev --setenv OUTSIDE_NETNS "$1" \
    /rehearsal/writercustodian
'''


class Refused(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def pin(value, width):
    return (type(value) is str and len(value) == width and
            re.fullmatch(r"[0-9a-f]+", value) and value != "0" * width)


def unique_keys(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, "duplicate JSON field")
        value[key] = item
    return value


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)


@contextmanager
def open_directory(path):
    parts = Path(path).parts
    require(parts[:1] == ("/",) and path == "/" + "/".join(parts[1:]) and
            ".." not in parts, "expected a canonical absolute directory")
    fd = os.open("/", DIRECTORY)
    try:
        for component in parts[1:]:
            child = os.open(component, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def regular_input(fd):
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
            info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o022,
            "expected an owned regular input without writable shares")
    return info


def load_lock(path, expected_hash, expected_source):
    require(pin(expected_hash, 64) and pin(expected_source, 40),
            "independent lock and source pins are required")
    parent, name = os.path.split(path)
    require(name not in ("", ".", ".."), "expected a lock file")
    with open_directory(parent) as directory, os.fdopen(os.open(name, FILE, dir_fd=directory), "rb") as source:
        size = regular_input(source.fileno()).st_size
        require(0 < size <= MAX_LOCK, "invalid release lock size")
        raw = source.read(MAX_LOCK + 1)
    require(len(raw) == size and hashlib.sha256(raw).hexdigest() == expected_hash,
            "release lock digest differs from the independent pin")
    lock = decode(raw)
    require(type(lock) is dict and set(lock) == {"schema", "source_commit", "platform", "roles"} and
            lock["schema"] == "writer-custodian-release-lock/v1" and
            lock["source_commit"] == expected_source and lock["platform"] == PLATFORM,
            "wrong reviewed release, platform or lock format")
    roles = lock["roles"]
    require(type(roles) is dict and set(roles) == set(ROLES), "wrong release executable roles")
    for entry in roles.values():
        require(type(entry) is dict and set(entry) == {"bytes", "sha256"} and
                type(entry["bytes"]) is int and 64 <= entry["bytes"] <= MAX_BINARY and
                pin(entry["sha256"], 64), "invalid executable size or pin")
    require(len({entry["sha256"] for entry in roles.values()}) == len(ROLES) and
            sum(entry["bytes"] for entry in roles.values()) <= MAX_ALL,
            "release executable roles share bytes or exceed the total budget")
    return lock


def seal_role(directory, name, expected):
    src = os.open(name, FILE, dir_fd=directory)
    try:
        info = regular_input(src)
        require(info.st_size == expected["bytes"] and info.st_mode & 0o111 and not info.st_mode & 0o6000,
                "unexpected release executable size or mode")
        writer = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            left = expected["bytes"]
            with os.fdopen(os.dup(writer), "wb") as out:
                while left:
                    chunk = os.read(src, min(left, 1024**2))
                    require(chunk, "truncated release executable")
                    out.write(chunk)
                    left -= len(chunk)
                require(not os.read(src, 1), "unexpected bytes follow release executable")
            os.fchmod(writer, 0o555)
            fcntl.fcntl(writer, fcntl.F_ADD_SEALS, SEALS)
            # Keep only this re-opened descriptor; a still writable open
            # description (even if sealed) can cause ETXTBSY on exec.
            fd = os.open("/proc/self/fd/" + str(writer), os.O_RDONLY | os.O_CLOEXEC)
            try:
                require(os.path.samestat(os.fstat(fd), os.fstat(writer)) and
                        fcntl.fcntl(fd, fcntl.F_GET_SEALS) == SEALS and
                        os.fstat(fd).st_size == expected["bytes"], "executable descriptor was not sealed")
                head = os.pread(fd, 64, 0)
                require(len(head) == 64 and head[:7] == b"\x7fELF\x02\x01\x01" and
                        struct.unpack_from("<HHI", head, 16) in ((2, 62, 1), (3, 62, 1)),
                        "not a Linux amd64 executable-format artifact")
                with os.fdopen(os.dup(fd), "rb") as held:
                    observed = hashlib.file_digest(held, "sha256").hexdigest()
                require(observed == expected["sha256"], "sealed bytes differ from their independent role pin")
                os.lseek(fd, 0, os.SEEK_SET)
                return fd
            except BaseException:
                os.close(fd)
                raise
        finally:
            os.close(writer)
    finally:
        os.close(src)


@contextmanager
def sealed_release(path, lock):
    result = {}
    try:
        with open_directory(path) as directory:
            for role in ROLES:
                result[role] = seal_role(directory, role, lock["roles"][role])
        yield result
    finally:
        for fd in result.values():
            os.close(fd)


def bounded_result(command, fds=(), timeout=85):
    deadline = time.monotonic() + timeout
    raw = bytearray()
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, pass_fds=fds,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}) as process:
        try:
            fd = process.stdout.fileno()
            with selectors.DefaultSelector() as selected:
                selected.register(fd, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    require(remaining > 0 and selected.select(remaining), "rehearsal exceeded its deadline")
                    chunk = os.read(fd, MAX_RESULT + 1 - len(raw))
                    if not chunk:
                        break
                    raw.extend(chunk)
                    require(len(raw) <= MAX_RESULT, "rehearsal exceeded its output budget")
            remaining = deadline - time.monotonic()
            require(remaining > 0, "rehearsal exceeded its deadline")
            require(process.wait(timeout=remaining) == 0 and time.monotonic() < deadline,
                    "rehearsal did not complete within the reviewed limits")
        finally:
            if process.poll() is None:
                # unshare execs the fixed shell; that shell execs bwrap,
                # whose --die-with-parent owns cleanup of the disposable PID namespace.
                process.kill()
    return bytes(raw)


def reviewed_rehearsal_result(raw):
    require(0 < len(raw) <= MAX_RESULT, "rehearsal did not emit bounded evidence")
    result = decode(raw)
    require(result == EXPECTED_RESULT, "rehearsal evidence differs from the reviewed claims")
    # Forward only our reviewed vocabulary, never potentially raw child output.
    return EXPECTED_RESULT


def execute_rehearsal(held):
    require(os.geteuid() != 0 and os.path.isdir("/usr/lib64"),
            "rehearsal requires unprivileged user namespaces and merged /usr")
    outside = os.readlink("/proc/self/ns/net")
    require(re.fullmatch(r"net:\[[0-9]+\]", outside), "cannot pin outer network namespace")
    fds = tuple(held[role] for role in ROLES)
    command = ["/usr/bin/unshare", "-Urn", "/bin/sh", "-eu", "-c", ISOLATED_RUN,
               "writercustodian-release", outside, *map(str, fds), LOOPBACK_SETUP]
    return reviewed_rehearsal_result(bounded_result(command, fds))


def operation(args):
    require(sys.platform == "linux" and platform.machine() == "x86_64", "only Linux amd64 is supported")
    require(hasattr(os, "memfd_create") and hasattr(hashlib, "file_digest") and
            all(hasattr(fcntl, name) for name in SEAL_NAMES + ("F_ADD_SEALS", "F_GET_SEALS")),
            "distro Python 3.11+ with Linux file seals is required")
    lock = load_lock(args.lock, args.lock_sha256, args.source)
    with sealed_release(args.artifacts, lock) as held:
        result = execute_rehearsal(held) if args.run else None
    return {
        "schema": "writer-custodian-release-evidence/v1", "platform": PLATFORM,
        "source_commit": lock["source_commit"], "input_lock_sha256": args.lock_sha256,
        "executable_roles": lock["roles"], "artifact_pins_verified": True,
        "synthetic_rehearsal": result, "installed_topology_qualified": False,
        "same_schema_forward_image_qualified": False, "deployment_authorized": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", required=True, help="offline reviewed role lock")
    parser.add_argument("--lock-sha256", required=True, help="independently reviewed exact lock SHA256")
    parser.add_argument("--source", required=True, help="independently reviewed exact source commit")
    parser.add_argument("--artifacts", required=True, help="local package export directory")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify-only", action="store_true")
    mode.add_argument("--run", action="store_true", help="run only inside the fixed disposable namespace")
    try:
        result = operation(parser.parse_args())
    except Refused as exc:
        raise SystemExit("writer custodian release check refused: " + str(exc))
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit("writer custodian release check refused: input or isolation unavailable")
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()

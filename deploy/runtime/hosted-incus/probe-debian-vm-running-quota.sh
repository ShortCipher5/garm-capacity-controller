#!/bin/sh
# Called only inside the offline qualification VM after stopped proof passes.
set -eu
umask 077
export LC_ALL=C
test "$#" -eq 4
name=$1 pool=$2 d=$3 driver=$4
case "$driver" in dir|zfs) ;; *) exit 2 ;; esac
case "$name" in gcc-stopped-*) ;; *) exit 2 ;; esac
case "$pool" in gccpool-*) ;; *) exit 2 ;; esac
case "$d" in /var/lib/gcc-stopped-quota.*) ;; *) exit 2 ;; esac
test "$(cat /sys/class/block/vda/serial)" = GCC-DISPOSABLE-ROOT
test "$(ls /sys/class/net)" = lo
test "$INCUS_DIR" = "$d/incus"
test -S "$INCUS_DIR/unix.socket"
dataset="$pool/containers/$name"
inc() { timeout 30 incus "$@" </dev/null; }
inside() { timeout 120 incus exec "$name" --env LC_ALL=C -- "$@" </dev/null; }

private_lxc_log() {
    # Incus v6.0.4: common.LogPath -> internal/util.LogPath -> $INCUS_DIR/logs.
    # Default-project instance names have no project prefix; LXC uses lxc.log.
    timeout 8 python3 - "$d" "$name" <<'PY_LXC_LOG'
import os
import re
import stat
import sys
from contextlib import ExitStack
from pathlib import PurePosixPath

root, name = sys.argv[1:]
parts = PurePosixPath(root).parts
match = re.fullmatch(r"gcc-stopped-quota\.([A-Za-z0-9]{8})", parts[-1] if parts else "")
if not match or not parts or parts[0] != "/" or ".." in parts or name != "gcc-stopped-" + match[1].lower():
    raise SystemExit("private lxc.log: rejected fixture identity")
try:
    with ExitStack() as stack:
        def open_at(path, flags, parent=None):
            fd = os.open(path, flags | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, fd)
            return fd

        directory = os.O_RDONLY | os.O_DIRECTORY
        parent = open_at("/", directory)
        for part in parts[1:]:
            parent = open_at(part, directory, parent)
        root_stat = os.fstat(parent)
        if root_stat.st_uid != os.geteuid() or stat.S_IMODE(root_stat.st_mode) not in (0o700, 0o710):
            raise ValueError("fixture directory is not owned and private")
        for part in ("incus", "logs", name):
            parent = open_at(part, directory, parent)
            info = os.fstat(parent)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError("log directory is not owner-controlled")
        def validate_file(info):
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
                raise ValueError("not an owned single-link regular file")

        expected = os.stat("lxc.log", dir_fd=parent, follow_symlinks=False)
        validate_file(expected)
        fd = open_at("lxc.log", os.O_RDONLY | os.O_NONBLOCK, parent)
        info = os.fstat(fd)
        validate_file(info)
        if (info.st_dev, info.st_ino) != (expected.st_dev, expected.st_ino):
            raise ValueError("file changed during diagnostic")
        data = os.pread(fd, 8192, max(0, info.st_size - 8192))
except (OSError, ValueError) as error:
    print("private lxc.log: unavailable or unsafe (" + (type(error).__name__) + ")", file=sys.stderr)
    raise SystemExit(1)
data = re.sub(rb"[^\n\t -~]", b"?", data)
data = data.replace(root.encode(), b"<fixture-dir>").replace(name.encode(), b"<fixture-instance>")
data = data.replace(("gccpool-" + match[1].lower()).encode(), b"<fixture-pool>")
if not data:
    print("private lxc.log: empty", file=sys.stderr)
    raise SystemExit(1)
for line in data.decode("ascii").splitlines()[-60:]:
    print("private lxc.log: " + line, file=sys.stderr)
PY_LXC_LOG
}

# liblxc resolves RootfsPath under the private pool after entering its user
# namespace. Grant only the observed mapped UID POSIX search on its ancestors.
# The Linux kernel POSIX ACL v2 xattr stores little-endian (tag, perm, id).
python3 - "$d" "$pool" "$name" <<'PY_STORAGE_ACL'
import errno
import json
import os
import re
import socket
import stat
import struct
import sys
from pathlib import Path


def acl_for_execute(uid):
    undefined = 0xffffffff
    entries = [(0x01, 7, undefined), (0x02, 1, uid), (0x04, 0, undefined),
               (0x10, 1, undefined), (0x20, 0, undefined)]
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)


def mapped_id(entries, kind):
    ids = [row["Hostid"] for row in entries if row[kind] is True and row["Nsid"] == 0
           and type(row["Maprange"]) is int and row["Maprange"] > 0]
    if len(ids) != 1 or type(ids[0]) is not int or not 65536 <= ids[0] < 2**31 - 1:
        raise ValueError("invalid or ambiguous unprivileged root mapping")
    return ids[0]


def required_ancestors(root, pool, name):
    manager = root / "incus"
    # Incus's LxcPath passed to forkstart; liblxc checks it as mapped UID.
    library_path = manager / "containers"
    storage = manager / "storage-pools" / pool / "containers"
    link = library_path / name
    expected = storage / name
    if not link.is_symlink() or link.resolve(strict=True) != expected:
        raise ValueError("instance link does not match the fixture volume")
    # Incus canonicalizes rootfs through this link. Its own startup code
    # sets the volume leaf owner and mode, so leave that leaf untouched.
    def chain(path):
        relative = path.relative_to(root)
        return [root.joinpath(*relative.parts[:i]) for i in range(len(relative.parts) + 1)]

    paths = tuple(dict.fromkeys(chain(library_path) + chain(expected.parent)))
    for p in paths:
        if p.resolve(strict=True) != p or not p.is_dir():
            raise ValueError("fixture ancestor redirects outside its exact path")
    return paths


root, pool, name = sys.argv[1:]
root = Path(root)
match = re.fullmatch(r"gcc-stopped-quota\.([A-Za-z0-9]{8})", root.name)
if not match or root.parent != Path("/var/lib") or root.resolve(strict=True) != root:
    raise SystemExit("unexpected private fixture root")
suffix = match[1].lower()
if os.geteuid() != 0 or pool != "gccpool-" + suffix or name != "gcc-stopped-" + suffix:
    raise SystemExit("unexpected private fixture identity")
data = json.loads((root / "instance.json").read_text())
config = data["expanded_config"]
assert data["name"] == name and config["security.privileged"] == "false"
assert not config.get("raw.idmap") and not config.get("raw.lxc")
mapping = json.loads(config["volatile.idmap.next"])
uid, gid = (mapped_id(mapping, key) for key in ("Isuid", "Isgid"))
manager = root / "incus"
# No ACL on the private API socket, database, keys, logs, state or volume leaf.
paths = required_ancestors(root, pool, name)
desired_acl = acl_for_execute(uid)
for p in paths:
    assert p.resolve(strict=True) == p
    fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        meta = os.fstat(fd)
        assert meta.st_uid == 0 and (meta.st_mode & 0o700) == 0o700
        os.setxattr(fd, "system.posix_acl_access", desired_acl)
        assert os.getxattr(fd, "system.posix_acl_access") == desired_acl
        assert stat.S_IMODE(os.fstat(fd).st_mode) == 0o710
    finally:
        os.close(fd)

def deny(action):
    try:
        action()
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            return
        raise
    raise PermissionError("unexpected access to private fixture state")

def control_checks(as_owner):
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid if as_owner else uid + 1)
    assert os.getuid() == (uid if as_owner else uid + 1) and os.getgroups() == []
    if not as_owner:
        for p in paths:
            deny(lambda: os.chdir(p))
        return
    for p in paths:
        os.chdir(p)
        deny(lambda: os.listdir(p))
    # Exercise the actual paths used at forkstart; no traversal of
    # control directories can be inherited from the granted ancestors.
    deny(lambda: os.listdir(manager / "database"))
    deny(lambda: os.listdir(root / "client"))
    deny(lambda: (root / "daemon.log").read_bytes())
    deny(lambda: (manager / "server.key").read_bytes())
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(2)
        deny(lambda: client.connect(str(manager / "unix.socket")))

for as_owner in (True, False):
    pid = os.fork()
    if pid == 0:
        try:
            control_checks(as_owner)
        except BaseException as exc:
            print("fixture storage/admin ACL check failed: " + type(exc).__name__, file=sys.stderr, flush=True)
            os._exit(1)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    if status != 0:
        raise SystemExit("fixture ACL boundary check failed")
print("Verified mapped-root search on both LXC and canonical storage ancestors; private admin state denied")
PY_STORAGE_ACL


# Preserve the original result and let the caller complete cleanup before its
# final serial marker. This static checkpoint never prints fixture values.
phase=start
trap 'rc=$?; if test "$rc" -ne 0; then printf "Running quota check failed: phase=%s rc=%s\n" "$phase" "$rc" >&2; fi' 0

# Incus 6.0.4 may return only the forkstart wrapper error. Collect the
# private instance log before the caller deletes the synthetic instance.
if inc start "$name" >"$d/start.log" 2>&1; then
    echo 'Incus started the disposable quota guest'
else
    rc=$?
    echo 'Incus start failed; bounded private instance log follows' >&2
    private_lxc_log || :
    {
        tail -c 1024 "$d/start.log"
        timeout 8 incus info --show-log "$name" </dev/null 2>&1 | head -c 8192
    } |
        LC_ALL=C tr -cd '\11\12\40-\176' |
        sed -E 's@/var/lib/gcc-stopped-quota\.[[:alnum:]]+@<fixture-dir>@g;
                s@gcc-stopped-[[:alnum:]]+@<fixture-instance>@g;
                s@gccpool-[[:alnum:]]+@<fixture-pool>@g' >&2
    exit "$rc"
fi
phase=running-identity
inc query "/1.0/instances/$name" >"$d/running.json"
python3 - "$d/instance.json" "$d/running.json" <<'PY'
import json, sys
with open(sys.argv[1]) as f: before = json.load(f)
with open(sys.argv[2]) as f: after = json.load(f)
assert after["status"] == "Running" and after["status_code"] == 103
assert after["expanded_devices"] == before["expanded_devices"]
assert after["expanded_config"]["volatile.uuid"] == before["expanded_config"]["volatile.uuid"]
assert all(after["expanded_config"][key] == "false"
           for key in ("security.privileged", "security.nesting", "security.guestapi"))
PY

phase=guest-isolation
isolation_rc=0
isolation_result=$(inside /bin/sh -eu -c '
for p in /dev/zfs /dev/incus/sock /dev/lxd/sock /run/incus/unix.socket /run/incus/unix.socket.user \
         /var/lib/incus/unix.socket /var/lib/incus/unix.socket.user; do
    if test -e "$p" || test -L "$p"; then
        printf "%s\n" forbidden-path-present
        exit 1
    fi
done
if ! interfaces=$(/bin/busybox ls /sys/class/net); then
    printf "%s\n" interface-list-failed
    exit 1
fi
if test "$interfaces" != lo; then
    printf "%s\n" interface-list-not-loopback-only
    exit 1
fi
printf "%s\n" isolation-ok
' 2>/dev/null) || isolation_rc=$?
case "$isolation_rc:$isolation_result" in
    0:isolation-ok) ;;
    1:forbidden-path-present|1:interface-list-failed|1:interface-list-not-loopback-only)
        printf 'Running guest isolation check failed: %s\n' "$isolation_result" >&2
        exit 1 ;;
    *)
        printf 'Running guest isolation check failed: guest-exec-or-unrecognized-result (rc=%s)\n' "$isolation_rc" >&2
        if test "$isolation_rc" -eq 0; then exit 1; else exit "$isolation_rc"; fi ;;
esac
if test "$driver" = zfs; then
    phase=dataset-baseline
    before=$(zfs get -Hp -o value used "$dataset")
    guid=$(zfs get -Hp -o value guid "$dataset")
    case "$before:$guid" in *[!0-9:]*) exit 1 ;; esac
    test "$guid" = "$(awk '$1=="guid" {print $2}' "$d/zfs.tsv")"
    test "$(zfs get -Hp -o value quota "$dataset")" = 268435456

    # Two normal application writes, bounded to 352 MiB of random data on the
    # synthetic guest's root volume. No device/admin interface is exercised.
    phase=under-quota-write
    inside /bin/busybox dd if=/dev/urandom of=/quota-under.bin bs=1048576 count=32 conv=fsync
    test "$(inside /bin/busybox stat -c %s /quota-under.bin)" = 33554432
    phase=over-quota-write
    rc=0
    inside /bin/busybox dd if=/dev/urandom of=/quota-over.bin bs=1048576 count=320 conv=fsync \
        >"$d/above-quota.log" 2>&1 || rc=$?
    test "$rc" -eq 1
    grep -Eq 'Disk quota exceeded|No space left on device' "$d/above-quota.log"
    partial=$(inside /bin/busybox stat -c %s /quota-over.bin)
    test "$partial" -ge 134217728
    test "$partial" -lt 335544320
    phase=dataset-after-write
    timeout 20 zpool sync "$pool"
    after=$(zfs get -Hp -o value used "$dataset")
    test "$after" -gt "$before"
    test "$after" -le 268435456
    test "$(zfs get -Hp -o value quota "$dataset")" = 268435456
    test "$(zfs get -Hp -o value guid "$dataset")" = "$guid"
fi
phase=stop-running-guest
inc stop --force "$name"
inc query "/1.0/instances/$name" >"$d/stopped-after.json"
python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); assert (v["status"],v["status_code"])==("Stopped",102)' "$d/stopped-after.json"
if test "$driver" = dir; then
    printf 'Verified exact-userspace dir guest start/stop and device/socket absence; no quota claim\n'
else
    printf 'Verified offline running guest socket/device absence and actual 256 MiB quota on the same dataset\n'
fi

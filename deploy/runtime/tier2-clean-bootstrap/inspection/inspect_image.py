"""Read-only facts from one separately reviewed clean bootstrap image."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys

SCHEMA = "garm-tier2-clean-bootstrap-inspection/v1"
BUILD_SCHEMA = "garm-tier2-clean-bootstrap-build-review/v1"
ESP = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
ROOT = "4f68bce3-e8cd-4db1-96e7-fbcaf984b709"
APPLIANCE = Path("/usr/local/lib/garm/clean-inspection-appliance")
HV = "/usr/bin/qemu-system-x86_64"
IMAGE_LIMIT = 128 * 1024**3
PACKAGE_NAMES = ("incus", "incus-base", "incus-client", "dnsmasq-base")
PAYLOADS = {"incus-base": "/usr/libexec/incus/incusd",
            "incus-client": "/usr/bin/incus", "dnsmasq-base": "/usr/sbin/dnsmasq"}
FORBIDDEN_STATE = (
    "/etc/incus", "/etc/garm", "/var/lib/garm", "/opt/garm", "/usr/local/libexec/garm",
    "/etc/garm-capacity-controller", "/var/lib/garm-capacity-controller",
    "/etc/garm-host-monitor", "/var/lib/garm-host-monitor",
)
RUNNER = re.compile(r"garm|capacity[-_]?(?:gateway|controller|tier)|runner[-_]?(?:placement|monitor|enrollment)",
                    re.I)
# Standard Debian/e2fsprogs clean ext4 subset; do not silently admit a new
# feature set. needs_recovery, orphan_present and journal_dev are not allowed.
EXT4_FEATURES = frozenset((
    "has_journal", "ext_attr", "resize_inode", "dir_index", "filetype", "extent", "64bit",
    "flex_bg", "sparse_super", "large_file", "huge_file", "dir_nlink", "extra_isize",
    "metadata_csum", "metadata_csum_seed", "orphan_file",
))
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]{0,95}")
VERSION = re.compile(r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~-]{0,78}")
FIELD = re.compile(r"[A-Za-z0-9][-A-Za-z0-9]*")
LEAF = re.compile(r"[A-Za-z0-9_.@+,=-]{1,255}")
MAX_DIR = 4096
FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK


class Refused(ValueError):
    pass


def need(ok, why):
    if not ok:
        raise Refused(why)


def sha(value):
    need(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) and any(c != "0" for c in value),
         "invalid SHA-256 pin")
    return value


def exact(value, names):
    need(type(value) is dict and set(value) == set(names.split()), "unexpected review fields")
    return value


def protected(meta, uid):
    return meta.st_uid in (0, uid) and meta.st_mode & 0o022 == 0


def identity(meta):
    return (meta.st_dev, meta.st_ino, meta.st_mode, meta.st_uid, meta.st_gid, meta.st_nlink,
            meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)


def hash_fd(fd, size):
    offset, h = 0, hashlib.sha256()
    while offset < size:
        chunk = os.pread(fd, min(size - offset, 1024 * 1024), offset)
        need(bool(chunk), "truncated host artifact")
        h.update(chunk)
        offset += len(chunk)
    need(not os.pread(fd, 1, size), "growing host artifact")
    return h.hexdigest()


@contextmanager
def artifact(root, name, limit, expected):
    fd = os.open(name, FLAGS, dir_fd=root)
    try:
        meta = os.fstat(fd)
        need(stat.S_ISREG(meta.st_mode) and protected(meta, os.geteuid()) and meta.st_nlink == 1
             and 0 < meta.st_size <= limit, "unprotected host artifact")
        need(hash_fd(fd, meta.st_size) == sha(expected), "host artifact hash mismatch")
        current = identity(meta)
        need(current == identity(os.fstat(fd)), "host artifact changed during verification")
        yield fd, meta.st_size
        need(current == identity(os.fstat(fd)) == identity(os.stat(name, dir_fd=root, follow_symlinks=False)),
             "host artifact custody changed")
    finally:
        os.close(fd)


def strict_json(raw):
    def pairs(items):
        result = dict(items)
        need(len(result) == len(items), "duplicate review fields")
        return result

    def refuse(_):
        raise Refused("nonfinite review number")

    result = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=refuse,
                        parse_float=refuse)
    canonical = json.dumps(result, sort_keys=True, separators=(",", ":")).encode("ascii")
    need(raw == canonical + b"\n", "review evidence is not canonical JSON")
    return result


def checked_review(raw, image_size, image_pin, recipe_pin):
    review = exact(strict_json(raw),
                   "schema image_sha256 image_size recipe_sha256 profile build_attestation_sha256 packages")
    need(review["schema"] == BUILD_SCHEMA and review["profile"] == "debian-trixie-amd64-clean-uefi/v1"
         and type(review["image_size"]) is int and review["image_size"] == image_size
         and review["image_sha256"] == image_pin and review["recipe_sha256"] == recipe_pin,
         "review is for a different image, recipe or profile")
    sha(review["build_attestation_sha256"])
    packages = exact(review["packages"], " ".join(PACKAGE_NAMES))
    for name, row in packages.items():
        exact(row, "version architecture deb_sha256 inrelease_sha256 packages_index_sha256 "
                   + ("payload_sha256" if name in PAYLOADS else ""))
        need(row["architecture"] == "amd64" and isinstance(row["version"], str)
             and len(row["version"]) <= 80 and VERSION.fullmatch(row["version"]) and not row["version"].endswith("-"),
             "reviewed binary package version or architecture refused")
        for key in set(row) - {"version", "architecture"}:
            sha(row[key])
    incus_body = packages["incus"]["version"].split(":")[-1]
    need(re.match(r"^[67][.][0-9]", incus_body), "unsupported Incus major version")
    return packages


def cp_status(raw):
    fields, packages, last = {}, {}, None

    def finish():
        if not fields:
            return
        name = fields.get("package")
        need(isinstance(name, str) and PACKAGE.fullmatch(name)
             and fields.get("status") == "install ok installed"
             and "triggers-pending" not in fields and "triggers-awaited" not in fields
             and "architecture" in fields and "version" in fields, "non-clean dpkg package state")
        key = (name, fields["architecture"])
        need(key not in packages, "duplicate dpkg package row")
        packages[key] = fields["version"]

    for line in raw.decode("utf-8").split("\n"):
        if not line:
            finish()
            fields, last = {}, None
        elif line[0] in " \t":
            need(last is not None and last not in {"package", "status", "version", "architecture"},
                 "ambiguous dpkg field continuation")
        else:
            name, sep, value = line.partition(":")
            need(sep and FIELD.fullmatch(name) and name.lower() not in fields, "ambiguous dpkg field")
            last = name.lower()
            fields[last] = value.strip(" \t")
    finish()
    need(bool(packages), "empty dpkg state")
    return packages


class GuestTree:
    def __init__(self, appliance):
        self.g = appliance

    def ls(self, directory):
        mode = self.g.lstatns(directory)["st_mode"]
        need(stat.S_ISDIR(mode), "non-directory in guest work path")
        names = self.g.ls(directory)
        need(len(names) <= MAX_DIR and len(names) == len(set(names))
             and all(LEAF.fullmatch(n) and n not in (".", "..") for n in names),
             "unclassifiable guest directory")
        return set(names)

    def mode(self, path):
        base = ""
        for leaf in path[1:].split("/"):
            if leaf not in self.ls(base or "/"):
                return None
            base += "/" + leaf
        return self.g.lstatns(path)["st_mode"]

    def file(self, path, limit, optional=False):
        mode = self.mode(path)
        if mode is None and optional:
            return None
        need(mode is not None and stat.S_ISREG(mode), "non-regular guest evidence")
        size = self.g.filesize(path)
        need(0 <= size <= limit, "guest evidence exceeds limit")
        raw = b"".join(self.read_range(path, size))
        need(len(raw) == size, "short guest evidence")
        return raw

    def read_range(self, path, size):
        for offset in range(0, size, 1024 * 1024):
            count = min(1024 * 1024, size - offset)
            raw = self.g.pread(path, count, offset)
            need(isinstance(raw, bytes) and len(raw) == count, "short guest evidence")
            yield raw

    def file_sha(self, path):
        mode = self.mode(path)
        need(mode is not None and stat.S_ISREG(mode), "required packaged executable absent")
        size = self.g.filesize(path)
        need(1 <= size <= 256 * 1024**2, "invalid executable size")
        h = hashlib.sha256()
        for chunk in self.read_range(path, size):
            h.update(chunk)
        return h.hexdigest()

    def absent(self, path):
        need(self.mode(path) is None, "unexpected guest state")

    def empty_dir(self, path, optional=False):
        exists = self.mode(path) is not None
        if exists:
            need(not self.ls(path), "guest state directory is not empty")
        else:
            need(optional, "required guest state directory absent")


def check_efi(tree):
    path = "/EFI/BOOT/BOOTX64.EFI"
    mode = tree.mode(path)
    need(mode is not None and stat.S_ISREG(mode), "UEFI loader missing")
    size = tree.g.filesize(path)
    need(512 <= size <= 256 * 1024**2, "UEFI loader invalid size")
    header = tree.g.pread(path, 64, 0)
    need(len(header) == 64 and header[:2] == b"MZ", "UEFI DOS header refused")
    offset = struct.unpack_from("<I", header, 60)[0]
    need(64 <= offset <= 65536 and offset + 94 <= size, "UEFI header outside supported bounds")
    pe = tree.g.pread(path, 94, offset)
    need(len(pe) == 94 and pe[:4] == b"PE\x00\x00" and struct.unpack_from("<H", pe, 4)[0] == 0x8664
         and struct.unpack_from("<H", pe, 20)[0] >= 70 and struct.unpack_from("<H", pe, 24)[0] == 0x20B
         and struct.unpack_from("<H", pe, 92)[0] == 10, "not an amd64 EFI application")


def check_root(tree, packages):
    release = tree.file("/usr/lib/os-release", 8192).decode("ascii").splitlines()
    for key, v in (("ID", "debian"), ("VERSION_CODENAME", "trixie")):
        actual = [row.split("=", 1)[1] for row in release if row.startswith(key + "=")]
        need(len(actual) == 1 and actual[0] in (v, '"' + v + '"'), "unexpected guest distribution")
    observed = cp_status(tree.file("/var/lib/dpkg/status", 16 * 1024**2))
    for name, row in packages.items():
        need(observed.get((name, "amd64")) == row["version"]
             and sum(n == name for n, _ in observed) == 1, "reviewed Debian package state mismatch")
        if name in PAYLOADS:
            need(tree.file_sha(PAYLOADS[name]) == row["payload_sha256"], "Debian binary payload mismatch")
    need(not any(RUNNER.search(name) for name, _ in observed), "runner plane package found")
    tree.empty_dir("/var/lib/dpkg/updates")
    need(tree.mode("/var/lib/dpkg/triggers") is not None and
         stat.S_ISDIR(tree.mode("/var/lib/dpkg/triggers")), "missing dpkg triggers directory")
    need(tree.file("/var/lib/dpkg/triggers/Unincorp", 1, optional=True) in (None, b""),
         "trigger queue not empty")
    for path in ("/var/lib/incus", "/var/lib/incus-user", "/run/incus"):
        tree.empty_dir(path, optional=True)
    for path in FORBIDDEN_STATE:
        tree.absent(path)
    for path in ("/etc/systemd/system", "/usr/lib/systemd/system"):
        for name in tree.ls(path):
            need(not RUNNER.search(name), "runner-plane systemd unit or drop-in found")
            if name.endswith((".wants", ".requires", ".upholds", ".d")):
                nested = path + "/" + name
                need(not any(RUNNER.search(unit) for unit in tree.ls(nested)),
                     "runner-plane service activation found")
    need(tree.file("/etc/machine-id", 64, optional=True) in (None, b"", b"uninitialized\n"),
         "baked machine ID")
    tree.absent("/var/lib/dbus/machine-id")
    if tree.mode("/etc/ssh") is not None:
        need(not any(n.startswith("ssh_host_") for n in tree.ls("/etc/ssh")), "baked SSH host key")
    tree.absent("/root/.ssh")


def require_clean_ext4(g):
    # List-only API, before any mount; never use tune2fs mutation or e2fsck.
    fields = g.tune2fs_l("/dev/sda2")
    need(type(fields) is list and 1 <= len(fields) <= 128, "unsupported ext4 superblock report")
    result = {}
    for pair in fields:
        need(type(pair) in (list, tuple) and len(pair) == 2, "invalid ext4 report field")
        key, value = pair
        need(type(key) is str and type(value) is str and 1 <= len(key) <= 128
             and len(value) <= 4096 and key not in result, "ambiguous ext4 report")
        result[key] = value
    need(result.get("Filesystem state") == "clean" and result.get("Journal inode") == "8"
         and not ({"Journal UUID", "Journal device", "First orphan inode"} & result.keys()),
         "ext4 is not clean with an internal journal")
    features = result.get("Filesystem features", "").split(" ")
    seen = set(features)
    need(len(features) == len(seen) and {"has_journal", "extent"} <= seen <= EXT4_FEATURES,
         "unknown ext4 features or pending recovery")


def inspect_filesystems(g, packages):
    disks = g.list_devices()
    need(disks == ["/dev/sda"] and g.part_get_parttype("/dev/sda") == "gpt"
         and g.list_partitions() == ["/dev/sda1", "/dev/sda2"], "unsupported disk layout")
    for part, tag, fs in ((1, ESP, "vfat"), (2, ROOT, "ext4")):
        device = "/dev/sda" + str(part)
        need(g.part_get_gpt_type("/dev/sda", part).lower() == tag and g.vfs_type(device) == fs,
             "unsupported disk partition role or filesystem")
    require_clean_ext4(g)
    tree = GuestTree(g)
    g.mount_ro("/dev/sda1", "/")
    check_efi(tree)
    g.umount_all()
    # Prevent journal replay even into the disposable copy-on-write layer.
    g.mount_options("ro,noload", "/dev/sda2", "/")
    check_root(tree, packages)
    g.umount_all()


def inspect_appliance(image, packages):
    # Site must independently review the installed guestfs/QEMU/fixed-appliance
    # closure. No path, backend, environment config or firmware comes from disk.
    for path in (APPLIANCE, *APPLIANCE.parents, Path(HV), *Path(HV).parents):
        st = path.lstat()
        need(st.st_uid == 0 and st.st_mode & 0o7022 == 0 and not stat.S_ISLNK(st.st_mode),
             "untrusted scanner runtime path")
    for name in ("kernel", "initrd", "root", "README.fixed"):
        st = (APPLIANCE / name).lstat()
        need(st.st_uid == 0 and st.st_mode & 0o7022 == 0 and stat.S_ISREG(st.st_mode),
             "untrusted fixed appliance file")
    import guestfs
    # Preserve duplicate tune2fs hash keys for fail-closed parsing. Stat
    # structs are still dictionaries in the Python binding.
    g = guestfs.GuestFS(python_return_dict=False, environment=False)
    try:
        g.set_backend("direct")
        g.set_path(str(APPLIANCE))
        g.set_hv(HV)
        g.set_network(False)
        g.add_drive_opts(image, format="raw", readonly=True, protocol="file")
        g.launch()
        inspect_filesystems(g, packages)
    finally:
        g.close()


def emit(bundle, image_pin, recipe_pin, review_pin, scan=inspect_appliance):
    image_pin, recipe_pin, review_pin = map(sha, (image_pin, recipe_pin, review_pin))
    root = os.open(bundle, FLAGS | os.O_DIRECTORY)
    try:
        need(protected(os.fstat(root), os.geteuid()), "unprotected inspection inputs")
        with artifact(root, "image.raw", IMAGE_LIMIT, image_pin) as (image, size):
            with artifact(root, "build-review.json", 64 * 1024, review_pin) as (review, length):
                raw = os.pread(review, length, 0)
                need(len(raw) == length and hashlib.sha256(raw).hexdigest() == review_pin,
                     "review evidence changed after custody check")
                packages = checked_review(raw, size, image_pin, recipe_pin)
                scan("/proc/" + str(os.getpid()) + "/fd/" + str(image), packages)
                # Detect backing inode mutation during scan, even if pathname held.
                need(hash_fd(image, size) == image_pin, "image changed during inspection")
    finally:
        os.close(root)
    return {"schema": SCHEMA, "image_sha256": image_pin, "recipe_sha256": recipe_pin,
            "packages": {
                name: {"version": packages[name]["version"], "state": "installed",
                       "provenance": "debian-archive", "architecture": "amd64"}
                for name in ("incus", "dnsmasq-base")},
            "package_journal": {"updates": "empty", "triggers": "empty"},
            "incus": {"configuration": "pristine", "storage": "none",
                      "networks": "none", "instances": "none"},
            "runner_plane": {"monitoring": "disabled", "enrollment": "none", "placement": "disabled"}}


def check_network():
    # Enforce a local sanity gate, not the creation of scanner isolation.
    # The commissioned outer namespace must independently deny host egress.
    with open("/proc/self/net/dev", encoding="ascii") as interfaces:
        names = [line.split(":", 1)[0].strip() for line in interfaces.readlines()[2:]]
    need(names == ["lo"], "scanner network is not loopback-only")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle")
    for arg in ("image-sha256", "recipe-sha256", "review-sha256"):
        p.add_argument("--" + arg, required=True)
    args = p.parse_args()
    try:
        need(os.geteuid() != 0 and os.getuid() == os.geteuid() and sys.flags.isolated,
             "scanner must run as a nonroot reviewer using Python isolated mode")
        need(set(os.environ) <= {"PATH", "LANG", "LC_ALL"} and
             os.environ.get("PATH") == "/usr/bin:/bin", "scanner process environment not fixed")
        check_network()
        data = emit(args.bundle, args.image_sha256, args.recipe_sha256, args.review_sha256)
    except (ValueError, OSError, RuntimeError, ImportError, RecursionError):
        print("Clean image inspection withheld (review pins, runtime, or image facts refused).", file=sys.stderr)
        return 1
    print(json.dumps(data, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

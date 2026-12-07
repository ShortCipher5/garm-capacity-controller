"""Offline only: prove one fixed-helper filesystem delta from a pinned clean image."""
import argparse
import collections
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time
import types

PROFILE = "debian-trixie-amd64-clean-uefi-fixed-helper/v2"
BUILD_SCHEMA = "garm-tier2-clean-bootstrap-fixed-helper-build-review/v2"
SCHEMA = "garm-tier2-clean-bootstrap-fixed-helper-filesystem-observation/v2"
RECIPE_SHA = "73ed4bb8a408d80764fe6df110e7a7d14332a0fb1078151069c2d0ae49002c92"
V1_INSPECTOR_SHA = "d81985ba14b223f7b6adb1e6ef3d70ccc703142449c46f019d06f162bdbd31be"
HELPER = "/usr/local/libexec/garm-prepared-configured-v1"
HELPER_SHA = "aa20a8cdbd942e8658b5c7688d3d4e202a7b1b1a5191e1e80ebc3830d5385379"
HELPER_BYTES = 23182
MANIFEST_SHA = "ae457456eb1310c252830ee2a324f5aec56b043a3e0e3e9185a26668d2210124"
HELPER_ANCESTORS = frozenset(("/", "/usr", "/usr/local", "/usr/local/libexec"))
FILE_CAP = 256 * 1024**2
ROOT_BYTES_CAP = 8 * 1024**3
ESP_CAP = 1024**3
PATH_CAP = 100000
SCAN_SECONDS = 1200


def reviewed_v1():
    # Load only this exact repo-owned source from a fixed sibling path, not
    # modules or a reader supplied by the image or its review inputs.
    source = Path(__file__).resolve().parent.parent / "inspection/inspect_image.py"
    with source.open("rb") as f:
        raw = f.read(65537)
    if len(raw) > 65536 or hashlib.sha256(raw).hexdigest() != V1_INSPECTOR_SHA:
        raise ValueError("unsupported v1 inspector bytes")
    implementation = types.ModuleType("_exact_clean_inspector_v1")
    exec(compile(raw, str(source), "exec"), implementation.__dict__)
    return implementation


V1 = reviewed_v1()
need = V1.need
Refused = V1.Refused


def hash_bytes(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def checked_candidate(raw, size, image_sha, baseline_sha, baseline_review_sha):
    x = V1.exact(V1.strict_json(raw), "schema profile image_size image_sha256 recipe_sha256 "
                 "baseline_image_sha256 baseline_build_review_sha256 build_attestation_sha256 "
                 "helper_sha256 helper_manifest_sha256")
    need(x["schema"] == BUILD_SCHEMA and x["profile"] == PROFILE and type(x["image_size"]) is int
         and x["image_size"] == size and x["image_sha256"] == image_sha and x["recipe_sha256"] == RECIPE_SHA
         and x["baseline_image_sha256"] == baseline_sha and x["baseline_build_review_sha256"] == baseline_review_sha
         and x["helper_sha256"] == HELPER_SHA and x["helper_manifest_sha256"] == MANIFEST_SHA,
         "v2 review does not bind the exact baseline and fixed helper profile")
    V1.sha(x["build_attestation_sha256"])


def decoded_review(fd, size, pin):
    raw = os.pread(fd, size, 0)
    need(len(raw) == size and hash_bytes(raw) == pin, "held review changed")
    return raw


def out_of_budget(deadline):
    need(time.monotonic() < deadline, "filesystem inspection time bound")


def file_hash(g, path, size, deadline):
    h = hashlib.sha256()
    for offset in range(0, size, 1024 * 1024):
        out_of_budget(deadline)
        count = min(1024 * 1024, size - offset)
        data = g.pread(path, count, offset)
        need(type(data) is bytes and len(data) == count, "short file in image inventory")
        h.update(data)
    return h.hexdigest()


def safe_text(value, bound):
    return (type(value) is str and 0 < len(value.encode("utf-8")) <= bound
            and all(ord(c) >= 32 and ord(c) != 127 for c in value))


def entry_name(name):
    return safe_text(name, 255) and "/" not in name and name not in (".", "..")


def listed_xattrs(g, path):
    # lgetxattrs operates on the link, not its target. Compare actual values
    # via length and digest, including POSIX ACL and file capability attrs.
    attrs = g.lgetxattrs(path)
    need(type(attrs) is list and len(attrs) <= 64, "unsupported xattr list")
    out = {}
    total = 0
    for attr in attrs:
        V1.exact(attr, "attrname attrval")
        name, raw = attr["attrname"], attr["attrval"]
        need(safe_text(name, 255) and name not in out and type(raw) is bytes and len(raw) <= 65536,
             "ambiguous xattr")
        total += len(raw)
        need(total <= 256 * 1024, "xattr inventory bound")
        out[name] = (len(raw), hash_bytes(raw))
    return tuple((name, *out[name]) for name in sorted(out))


def forbidden_name(path, candidate):
    if candidate and path == HELPER:
        return False
    name = path.rsplit("/", 1)[-1]
    return V1.RUNNER.search(name) is not None or name.startswith("ssh_host_") or name in {
        "authorized_keys", "authorized_keys2", "authorized_keys.d", ".ssh",
    }


def account_review(g):
    tree = V1.GuestTree(g)
    for path in ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow"):
        raw = tree.file(path, 2 * 1024**2, optional=path.endswith("shadow"))
        if raw is None:
            continue
        names = set()
        for line in raw.decode("utf-8").splitlines():
            name, sep, _ = line.partition(":")
            need(sep and safe_text(name, 128) and name not in names and not V1.RUNNER.search(name),
                 "runner principal or unclassifiable local account database")
            names.add(name)
        need(bool(names), "empty account database")


def collect_root(g, candidate, deadline):
    """Whole mounted path/inode census; unsupported objects are not skipped."""
    root = g.lstatns("/")
    need(type(root) is dict and type(root.get("st_dev")) is int, "unsupported root device")
    device = root["st_dev"]
    raw, inode_paths, directories = {}, {}, set()
    remaining, bytes_read = ["/"], 0
    while remaining:
        out_of_budget(deadline)
        path = remaining.pop()
        need(path not in raw and len(raw) < PATH_CAP and len(path.encode("utf-8")) <= 4096,
             "path inventory bound or ambiguity")
        need(not forbidden_name(path, candidate), "unexpected runner namespace or credential path")
        s = g.lstatns(path)
        names = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size")
        need(type(s) is dict and all(type(s.get(key)) is int for key in names)
             and s["st_dev"] == device and all(s[key] >= 0 for key in names)
             and s["st_ino"] > 0 and s["st_nlink"] > 0, "unsupported inode facts")
        mode, inode, nlink = s["st_mode"], s["st_ino"], s["st_nlink"]
        kind = stat.S_IFMT(mode)
        attr = listed_xattrs(g, path)
        value = None
        if kind == stat.S_IFDIR:
            need(inode not in directories and inode not in inode_paths, "directory alias")
            directories.add(inode)
            children = g.ls(path)
            need(type(children) is list and len(children) <= V1.MAX_DIR and
                 all(entry_name(name) for name in children) and len(children) == len(set(children)),
                 "unclassifiable guest directory")
            need(len(raw) + len(remaining) + len(children) + 1 <= PATH_CAP, "pending path inventory bound")
            remaining.extend(path.rstrip("/") + "/" + name for name in sorted(children, reverse=True))
        elif kind == stat.S_IFREG:
            size = s["st_size"]
            need(size <= FILE_CAP and bytes_read + size <= ROOT_BYTES_CAP, "file census byte bound")
            bytes_read += size
            value = (size, file_hash(g, path, size, deadline))
        elif kind == stat.S_IFLNK:
            value = g.readlink(path)
            need(nlink == 1 and safe_text(value, 4096), "unclassifiable link or alias")
        else:
            raise Refused("special file outside supported clean image contract")
        if kind != stat.S_IFDIR:
            need(inode not in directories, "conflicting inode kind")
            inode_paths.setdefault(inode, []).append(path)
        after = g.lstatns(path)
        need(all(after.get(key) == s[key] for key in names), "guest inode changed during census")
        raw[path] = (mode, s["st_uid"], s["st_gid"], nlink, attr, value, inode)

    groups = {}
    for inode, paths in inode_paths.items():
        out_of_budget(deadline)
        group = tuple(sorted(paths))
        representative = raw[group[0]]
        need(len(group) == representative[3] and all(raw[p][:-1] == representative[:-1] for p in group),
             "incomplete hardlink census")
        groups[inode] = group
    result = {}
    for path, (mode, uid, gid, links, attrs, value, inode) in raw.items():
        # Compare topology by paths, not physical inode numbers. An ordinary
        # file addition leaves the existing directory nlink unchanged.
        result[path] = (mode, uid, gid, links, attrs, value, groups.get(inode, ()))
    return result


def resolve_image_link(nodes, path):
    # Resolve entirely in the observed namespace; never ask the appliance to
    # follow a guest symlink, mount arbitrary targets, or traverse host paths.
    pending, resolved, followed, steps = collections.deque(path.split("/")), [], 0, 0
    while pending:
        part = pending.popleft()
        steps += 1
        need(steps <= 4096, "link resolution path bound")
        if part in ("", "."):
            continue
        if part == "..":
            if resolved:
                resolved.pop()
            continue
        node_path = "/" + "/".join((*resolved, part))
        item = nodes.get(node_path)
        if item is None:
            return None
        mode, target = item[0], item[5]
        if stat.S_ISLNK(mode):
            followed += 1
            if followed > 40:  # Linux does not resolve this as an alias.
                return None
            if target.startswith("/"):
                resolved.clear()
            pending.extendleft(reversed(target.split("/")))
        else:
            if pending and not stat.S_ISDIR(mode):
                return None
            resolved.append(part)
    return "/" + "/".join(resolved)


def check_exact_delta(before, after, before_esp, after_esp):
    need(before_esp == after_esp and HELPER not in before
         and set(after) == set(before) | {HELPER}, "not exactly one fixed-helper path delta")
    for path, item in before.items():
        other = after[path]
        left, right = item[-1], other[-1]
        need(item[:-1] == other[:-1] and left[:1] == right[:1] and
             (not left or path != left[0] or left == right), "existing image filesystem facts changed")
    want = (stat.S_IFREG | 0o500, 0, 0, 1, (), (HELPER_BYTES, HELPER_SHA), (HELPER,))
    need(after[HELPER] == want, "helper bytes, owner, mode, attributes, or alias mismatch")
    for path in HELPER_ANCESTORS:
        entry = after.get(path)
        need(entry is not None and stat.S_ISDIR(entry[0]) and entry[0] & 0o7022 == 0
             and entry[1:3] == (0, 0) and not entry[4], "unprotected fixed-helper parent")
    for path, entry in after.items():
        if stat.S_ISLNK(entry[0]):
            target = resolve_image_link(after, path)
            need(target != HELPER and target not in HELPER_ANCESTORS, "fixed-helper namespace alias")


def scan_filesystems(g, packages, candidate, deadline):
    out_of_budget(deadline)
    need(g.list_devices() == ["/dev/sda"] and g.part_get_parttype("/dev/sda") == "gpt"
         and g.list_partitions() == ["/dev/sda1", "/dev/sda2"], "unsupported image layout")
    for number, tag, fs in ((1, V1.ESP, "vfat"), (2, V1.ROOT, "ext4")):
        device = "/dev/sda" + str(number)
        need(g.part_get_gpt_type("/dev/sda", number).lower() == tag and g.vfs_type(device) == fs,
             "unsupported image partition role")
    V1.require_clean_ext4(g)
    n = g.blockdev_getsize64("/dev/sda1")
    need(type(n) is int and 512 <= n <= ESP_CAP, "ESP exceeds supported bounds")
    esp_sha = V1.sha(g.checksum_device("sha256", "/dev/sda1"))
    tree = V1.GuestTree(g)
    g.mount_ro("/dev/sda1", "/")
    try:
        V1.check_efi(tree)
    finally:
        g.umount_all()
    g.mount_options("ro,noload", "/dev/sda2", "/")
    try:
        V1.check_root(tree, packages)
        account_review(g)
        return collect_root(g, candidate, deadline), esp_sha
    finally:
        g.umount_all()


@contextmanager
def readonly_appliance(image):
    # Same fixed, reviewed application closure and read-only, NIC-free raw
    # drive attachment as v1. No reader, path or firmware comes from the image.
    for path in (V1.APPLIANCE, *V1.APPLIANCE.parents, Path(V1.HV), *Path(V1.HV).parents):
        s = path.lstat()
        need(s.st_uid == 0 and not s.st_mode & 0o7022 and not stat.S_ISLNK(s.st_mode),
             "untrusted scanner runtime path")
    for name in ("kernel", "initrd", "root", "README.fixed"):
        s = (V1.APPLIANCE / name).lstat()
        need(s.st_uid == 0 and not s.st_mode & 0o7022 and stat.S_ISREG(s.st_mode),
             "untrusted fixed appliance file")
    import guestfs
    g = guestfs.GuestFS(python_return_dict=False, environment=False)
    try:
        g.set_backend("direct")
        g.set_path(str(V1.APPLIANCE))
        g.set_hv(V1.HV)
        g.set_network(False)
        g.add_drive_opts(image, format="raw", readonly=True, protocol="file")
        g.launch()
        yield g
    finally:
        g.close()


def emit(bundle, profile, image_sha, candidate_review_sha, baseline_sha, baseline_review_sha, open_image=readonly_appliance):
    need(profile == PROFILE, "explicit v2 profile required")
    image_sha, candidate_review_sha, baseline_sha, baseline_review_sha = map(
        V1.sha, (image_sha, candidate_review_sha, baseline_sha, baseline_review_sha))
    need(image_sha != baseline_sha and candidate_review_sha != baseline_review_sha,
         "different candidate and baseline artifacts required")
    deadline = time.monotonic() + SCAN_SECONDS
    root = os.open(bundle, V1.FLAGS | os.O_DIRECTORY)
    try:
        need(V1.protected(os.fstat(root), os.geteuid()), "unprotected image review bundle")
        with (V1.artifact(root, "baseline.raw", V1.IMAGE_LIMIT, baseline_sha) as (base, base_size),
              V1.artifact(root, "baseline-build-review.json", 64 * 1024, baseline_review_sha) as (breview, brsize),
              V1.artifact(root, "image.raw", V1.IMAGE_LIMIT, image_sha) as (image, size),
              V1.artifact(root, "build-review-v2.json", 64 * 1024, candidate_review_sha) as (creview, crsize)):
            need(base_size == size, "candidate image size differs from pinned baseline")
            packages = V1.checked_review(decoded_review(breview, brsize, baseline_review_sha),
                                         base_size, baseline_sha, RECIPE_SHA)
            checked_candidate(decoded_review(creview, crsize, candidate_review_sha),
                              size, image_sha, baseline_sha, baseline_review_sha)
            prefix = "/proc/" + str(os.getpid()) + "/fd/"
            with open_image(prefix + str(base)) as guest:
                before, before_esp = scan_filesystems(guest, packages, False, deadline)
            with open_image(prefix + str(image)) as guest:
                after, after_esp = scan_filesystems(guest, packages, True, deadline)
            check_exact_delta(before, after, before_esp, after_esp)
            need(V1.hash_fd(base, base_size) == baseline_sha and V1.hash_fd(image, size) == image_sha,
                 "held image changed during filesystem inspection")
            out_of_budget(deadline)
    finally:
        os.close(root)
    h = hashlib.sha256()
    for path in sorted(after):
        out_of_budget(deadline)
        entry = after[path]
        group = entry[-1]
        h.update(canonical([path, *entry[:-1], group if not group or path == group[0] else group[0]]) + b"\n")
    return {
        "schema": SCHEMA, "profile": PROFILE, "image_sha256": image_sha,
        "baseline_image_sha256": baseline_sha, "baseline_build_review_sha256": baseline_review_sha,
        "candidate_build_review_sha256": candidate_review_sha, "recipe_sha256": RECIPE_SHA,
        "root_census_sha256": h.hexdigest(), "esp_sha256": after_esp,
        "filesystem_delta": {"added": HELPER, "uid": 0, "gid": 0, "mode": "0500", "bytes": HELPER_BYTES,
                             "sha256": HELPER_SHA, "manifest_sha256": MANIFEST_SHA},
        "scope": "offline_image_filesystem_only", "command_authority": "none",
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle")
    p.add_argument("--profile", required=True, choices=(PROFILE,))
    for name in ("image-sha256", "candidate-review-sha256", "baseline-sha256", "baseline-review-sha256"):
        p.add_argument("--" + name, required=True)
    a = p.parse_args()
    try:
        need(os.geteuid() != 0 and os.getuid() == os.geteuid() and sys.flags.isolated
             and set(os.environ) <= {"PATH", "LANG", "LC_ALL"}
             and os.environ.get("PATH") == "/usr/bin:/bin", "unqualified scanner process")
        V1.check_network()
        data = emit(a.bundle, a.profile, a.image_sha256, a.candidate_review_sha256,
                    a.baseline_sha256, a.baseline_review_sha256)
    except (OSError, RuntimeError, ValueError, RecursionError, ImportError):
        print("Fixed-helper image filesystem observation withheld.", file=sys.stderr)
        return 1
    print(canonical(data).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

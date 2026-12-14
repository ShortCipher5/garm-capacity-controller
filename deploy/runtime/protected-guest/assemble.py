"""Assemble deterministic, unsigned Incus fixture archives from reviewed staged bytes.

The explicit v3 lock profile binds a reviewed stage-v3 inventory to an
offline assembly receipt. It never imports or boots an image, executes any
runner file, verifies vendor signatures, or issues image approval.
"""
import argparse
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import tempfile

import runner_layout_v3
import stage_runner

INIT = "usr/lib/garm-capacity/protected-init"
RUNNER_ROOT = "opt/actions-runner"
LISTENER = RUNNER_ROOT + "/bin/Runner.Listener"
LISTENER_DLL = LISTENER + ".dll"
SHA = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[A-Za-z0-9._+-]+")
ARCH = {"x86_64": (62, 2), "aarch64": (183, 2)}
MAX_FILE = 1 << 29
MAX_PAYLOAD = 1 << 29
COPY_CHUNK = 1 << 20
MAX_LOCK_BYTES = 4 << 20
ASSEMBLY_V3 = "protected-guest-assembly-v3"
ASSEMBLY_V4 = "protected-guest-assembly-v4"
VERSIONED_ASSEMBLIES = (ASSEMBLY_V3, ASSEMBLY_V4)
V4_MARKERS = frozenset(("var/lib/garm-capacity/.protected-runner-layout",
                         "run/garm-capacity/.protected-runner-layout"))
V4_PID1_LINKS = {"sbin": "usr/sbin", "usr/sbin/init": "../lib/garm-capacity/protected-init"}
V4_LAYOUT_PATH = "usr/lib/garm-capacity/protected-runner-layout-v4.json"
V4_LAYOUT = "protected-runner-layout/v4"
V4_ARCHIVE = "baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40"
V4_PROFILE = {"id": "gha-2-338-2-linux-x64-debian13-v1",
              "max_file_bytes": 512 << 20, "max_payload_bytes": 1 << 30,
              "max_rootfs_members": 20000}

RECEIPT_V3 = "protected-guest-assembly-receipt-v3"
DEFAULT_DIRS = {"dev": 0o755, "proc": 0o755, "sys": 0o755, "run": 0o755, "tmp": 0o1777}


def need(valid, error):
    if not valid:
        raise ValueError(error)


def digest(payload):
    return hashlib.sha256(payload).hexdigest()


def checked_shape(value, fields):
    need(type(value) is dict and set(value) == set(fields), "unexpected lock fields")


def decode(raw):
    def pairs(items):
        obj = {}
        for name, value in items:
            need(name not in obj, "duplicate lock field")
            obj[name] = value
        return obj
    return json.loads(raw, object_pairs_hook=pairs)


def member_path(name):
    path = PurePosixPath(name)
    need(type(name) is str and name == path.as_posix() and not path.is_absolute()
         and all(NAME.fullmatch(p) and p not in {".", ".."} for p in path.parts)
         and 0 < len(path.parts) <= 32 and len(name) <= 240, "unsafe member path")
    need(path.parts[0] not in {"dev", "proc", "sys", "run", "tmp", "workspace"}, "runtime-only path in staged source")
    return path


def file_digest(path):
    value = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            value.update(chunk)
    return value.hexdigest()


@contextmanager
def staged_parent(root, name, parts=None):
    parts = member_path(name).parts if parts is None else parts
    # Keep the same verified root for all reads; every descent is relative
    # to a held directory descriptor and refuses symlinks.
    fd = os.dup(root)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            need(not os.fstat(fd).st_mode & 0o022, "writable staged ancestor")
        yield fd, parts[-1]
    finally:
        os.close(fd)


@contextmanager
def open_staged(root, name, mode, *, parts=None, limit=None):
    limit = MAX_FILE if limit is None else limit
    with staged_parent(root, name, parts) as (parent, leaf):
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 <= st.st_size <= limit
                 and stat.S_IMODE(st.st_mode) == mode and not os.listxattr(stream.fileno()), "unsafe staged file")
            yield stream, st


class TarInput:
    """Hash the exact chunks emitted, not a separate read of the source."""

    def __init__(self, stream, entrypoint):
        self.stream = stream
        self.hash = hashlib.sha256()
        self.prefix = bytearray() if entrypoint else None

    def read(self, size):
        need(0 <= size <= COPY_CHUNK, "unbounded tar input read")
        data = self.stream.read(size)
        self.hash.update(data)
        if self.prefix is not None and len(self.prefix) < 64:
            self.prefix.extend(data[:64 - len(self.prefix)])
        return data


def check_os_links(links, regular, directories, *, forbid_runner=False):
    edges = {}
    for name, target in links.items():
        need(type(target) is str and 0 < len(target) <= 100, "invalid link target")
        pieces = target.split("/")
        parent = list(member_path(name).parts[:-1])
        # Only leading parent steps. No lexical cancellation after descending
        # into a possibly symlinked directory is ever accepted.
        while pieces and pieces[0] == "..":
            need(parent, "link target escapes root")
            parent.pop()
            pieces.pop(0)
        need(pieces and all(NAME.fullmatch(p) and p not in (".", "..") for p in pieces), "unsafe link target")
        resolved = member_path("/".join(parent + pieces)).as_posix()
        if forbid_runner:
            need(resolved != RUNNER_ROOT and not resolved.startswith(RUNNER_ROOT + "/") and
                 not RUNNER_ROOT.startswith(resolved + "/"), "OS link crosses runner tree")
        edges[name] = resolved
    need(not (set(edges) & directories), "link is an inventoried path ancestor")
    done = set()
    for name in edges:
        path, seen = name, set()
        while path in edges and path not in done:
            need(path not in seen, "link graph cycle")
            seen.add(path)
            path = edges[path]
        need(path in done or path in regular or path in directories, "link resolves outside approved inventory")
        done.update(seen)


def verify_links(root, links, regular, directories, *, forbid_runner=False):
    check_os_links(links, regular, directories, forbid_runner=forbid_runner)
    for name, target in links.items():
        with staged_parent(root, name) as (parent, leaf):
            need(os.readlink(leaf, dir_fd=parent) == target, "staged link target mismatch")


def elf_bytes(data, arch):
    machine, elf_class = ARCH[arch]
    return (len(data) >= 64 and data[:4] == b"\x7fELF" and data[4:7] == bytes((elf_class, 1, 1))
            and int.from_bytes(data[16:18], "little") in (2, 3)
            and int.from_bytes(data[18:20], "little") == machine)


def add(tar, name, epoch, mode, reader=None, size=0):
    obj = tarfile.TarInfo(name)
    obj.uid = obj.gid = 0
    obj.uname = obj.gname = "root"
    obj.mtime, obj.mode = epoch, mode
    if reader is None:
        obj.type = tarfile.DIRTYPE
        tar.addfile(obj)
    else:
        obj.size = size
        tar.addfile(obj, reader)


def rootfs_archive(path, epoch, root, files, directories, links, arch, *, plan=None, profile=None):
    total = 0
    with tarfile.open(path, "x", format=tarfile.USTAR_FORMAT, copybufsize=COPY_CHUNK) as tar:
        for name, mode in sorted(directories):
            add(tar, name, epoch, mode)
        for name, mode, expected in files:
            if plan is None:
                opened = open_staged(root, name, mode)
            else:
                opened = open_staged(root, name, mode, parts=plan["parts"][name], limit=profile["max_file_bytes"])
            with opened as (stream, before):
                total += before.st_size
                limit = MAX_PAYLOAD if plan is None else profile["max_payload_bytes"]
                need(total <= limit, "staged payload exceeds aggregate limit")
                if plan is not None:
                    need(before.st_size == plan["regular"][name]["size"], "staged v3 size does not match lock")
                body = TarInput(stream, name in (INIT, LISTENER))
                add(tar, name, epoch, mode, body, before.st_size)
                need(not stream.read(1) and body.hash.hexdigest() == expected, "staged hash or size mismatch")
                after = os.fstat(stream.fileno())
                need((before.st_size, before.st_mode, before.st_nlink, before.st_ctime_ns) ==
                     (after.st_size, after.st_mode, after.st_nlink, after.st_ctime_ns), "staged file changed while read")
                if body.prefix is not None:
                    need(mode == 0o555 and elf_bytes(body.prefix, arch),
                         "entrypoint is not a pinned executable for target architecture")
        for name, target in sorted(links):
            if plan is not None and name in plan["runner_links"]:
                verify_runner_link(root, name, target, plan["parts"][name])
            obj = tarfile.TarInfo(name)
            obj.type, obj.linkname = tarfile.SYMTYPE, target
            obj.uid = obj.gid = 0
            obj.uname = obj.gname = "root"
            obj.mtime, obj.mode = epoch, 0o777
            tar.addfile(obj)


def pinned_hash(value):
    return type(value) is str and bool(SHA.fullmatch(value)) and value != "0" * 64


def read_stage_lock(path, role="runner stage lock"):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        need(stat.S_ISREG(os.fstat(f.fileno()).st_mode), f"unsafe {role} input")
        raw = f.read(MAX_LOCK_BYTES + 1)
    need(len(raw) <= MAX_LOCK_BYTES, f"{role} too large")
    return raw


def prepare_v3(lock, stage_raw, stage_pin, expected_commit):
    """Build a bounded offline projection from two separately pinned locks."""
    checked_shape(lock, ("schema", "commit", "architecture", "epoch", "runner_release",
                         "runner_uid", "runner_gid", "runner_bundle_sha256", "input_digests",
                         "files", "runner_stage_lock_sha256", "runner_layout_version", "image_profile"))
    v4 = lock["schema"] == ASSEMBLY_V4
    need(lock["schema"] in VERSIONED_ASSEMBLIES and type(expected_commit) is str and
         re.fullmatch(r"[0-9a-f]{40}", expected_commit) and lock["commit"] == expected_commit,
         "unapproved v3 source revision")
    need(lock["architecture"] == "x86_64" and type(lock["epoch"]) is int and
         0 < lock["epoch"] <= 0x7fffffff, "invalid v3 image metadata")
    need(type(lock["runner_release"]) is str and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", lock["runner_release"]),
         "unreviewed runner release")
    need(all(type(lock[k]) is int and 1000 <= lock[k] < 65535 and lock[k] != 65534
             for k in ("runner_uid", "runner_gid")), "invalid v3 runner identity")
    profile = lock["image_profile"]
    checked_shape(profile, ("id", "max_file_bytes", "max_payload_bytes", "max_rootfs_members"))
    need(type(profile["id"]) is str and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", profile["id"]) and
         all(type(profile[k]) is int for k in ("max_file_bytes", "max_payload_bytes", "max_rootfs_members")) and
         0 < profile["max_file_bytes"] <= MAX_FILE and
         profile["max_file_bytes"] <= profile["max_payload_bytes"] <= (1 << 30 if v4 else MAX_PAYLOAD) and
         0 < profile["max_rootfs_members"] <= 20000, "invalid reviewed v3 image profile")
    pins = lock["input_digests"]
    checked_shape(pins, ("base_rootfs", "runner_archive", "go_toolchain"))
    need(all(pinned_hash(value) for value in pins.values()), "missing provenance pin")
    need(not v4 or (profile == V4_PROFILE and lock["runner_release"] == "2.338.2"
                    and pins["runner_archive"] == V4_ARCHIVE), "wrong fixed v4 profile or runner pin")
    layout_version = V4_LAYOUT if v4 else runner_layout_v3.LAYOUT_VERSION
    need(lock["runner_layout_version"] == layout_version and pinned_hash(lock["runner_bundle_sha256"]),
         "unapproved runner layout")
    need(type(stage_raw) is bytes and 0 < len(stage_raw) <= MAX_LOCK_BYTES and
         pinned_hash(stage_pin) and stage_pin == lock["runner_stage_lock_sha256"],
         "missing independently approved stage lock")
    stage, _ = stage_runner.parse_lock(stage_raw, stage_pin)
    need(stage["schema"] == stage_runner.SCOPED_SCHEMA and stage["archive_sha256"] == pins["runner_archive"],
         "wrong stage schema or runner archive pin")

    rows = lock["files"]
    need(type(rows) is dict and {INIT, LISTENER, LISTENER_DLL} <= rows.keys() and len(rows) <= 12000,
         "incomplete staged v3 inventory")
    regular, runner_files, runner_links, os_links = {}, {}, {}, {}
    parents, parts_by_name = set(), {}
    prefix = RUNNER_ROOT + "/"
    for name, value in rows.items():
        need(type(name) is str and name != RUNNER_ROOT, "invalid staged v3 leaf")
        runner_member = name.startswith(prefix)
        if runner_member:
            relative = name[len(prefix):]
            tail = stage_runner.path_parts(relative, scoped=True)
            need(len(tail) >= 2 and tail[0] in ("bin", "externals"), "invalid runner member")
            parts = (*RUNNER_ROOT.split("/"), *tail)
            need(len(parts) <= 32 and len(name) <= 240, "oversized assembly member path")
        elif v4 and name in V4_MARKERS:
            # Exact literal exception to the ban on preseeded /run content.
            parts = tuple(name.split("/"))
        else:
            parts = member_path(name).parts
            if v4:
                need(not any(parts[:len(prefix)] == prefix for prefix in
                             (("var", "lib", "garm-capacity"), ("etc", "garm-capacity"))),
                     "runtime-only protected state in staged source")
        parts_by_name[name] = tuple(parts)
        parents.update("/".join(parts[:i]) for i in range(1, len(parts)))
        need(len(rows) + len(parents) + len(DEFAULT_DIRS) <= profile["max_rootfs_members"],
             "v3 image exceeds reviewed member budget")
        if type(value) is dict and set(value) == {"target"}:
            need(name not in (INIT, LISTENER, LISTENER_DLL), "protected entrypoint must be regular")
            if runner_member:
                runner_links[relative] = value["target"]
            else:
                os_links[name] = value["target"]
        else:
            checked_shape(value, ("sha256", "size", "mode"))
            need(pinned_hash(value["sha256"]) and value["mode"] in (("0600",) if v4 and name in V4_MARKERS else ("0444", "0555")) and
                 type(value["size"]) is int and 0 <= value["size"] <= profile["max_file_bytes"],
                 "invalid or oversized staged v3 file")
            regular[name] = value
            if runner_member:
                runner_files[relative] = value
    need(not (parents & rows.keys()), "staged v3 leaf is an ancestor")
    need(regular[INIT]["mode"] == "0555" and regular[LISTENER]["mode"] == "0555",
         "protected entrypoint must be executable")
    need(runner_files == stage["files"] and runner_links == stage["links"],
         "assembly runner rows do not match pinned stage lock")
    # Position/type/hash/metadata were checked separately. The layout digest
    # covers only paths, content digests and literal link text, not approval.
    layout = {"files": {name: f["sha256"] for name, f in runner_files.items()}, "links": runner_links}
    layout_digest = runner_layout_v3.runner_layout_digest_v4 if v4 else runner_layout_v3.runner_layout_digest_v3
    need(layout_digest(layout) == lock["runner_bundle_sha256"],
         "runner v3 layout digest mismatch")
    if v4:
        empty_marker = {"sha256": digest(b""), "size": 0, "mode": "0600"}
        need(all(regular.get(name) == empty_marker for name in V4_MARKERS),
             "two exact empty v4 layout markers required")
        need(all(os_links.get(name) == target for name, target in V4_PID1_LINKS.items()),
             "v4 PID1 must resolve through the pinned usrmerge links to protected-init")
        wire = runner_layout_v3.canonical_runner_layout_v4(layout)
        need(regular.get(V4_LAYOUT_PATH) == {"sha256": digest(wire), "size": len(wire), "mode": "0444"},
             "missing or inconsistent v4 layout document")
    dirs = {name: 0o755 for name in parents} | DEFAULT_DIRS
    check_os_links(os_links, set(regular), set(dirs), forbid_runner=True)
    payload_bytes = sum(f["size"] for f in regular.values())
    members = len(rows) + len(dirs)
    need(payload_bytes <= profile["max_payload_bytes"] and members <= profile["max_rootfs_members"],
         "v3 image exceeds reviewed aggregate or member budget")
    links = {prefix + name: target for name, target in runner_links.items()}
    return {"parts": parts_by_name, "directories": dirs, "regular": regular,
            "os_links": os_links, "runner_links": links, "payload_bytes": payload_bytes, "rootfs_members": members}


def v3_receipt_fields(lock, plan):
    return {"schema": ("protected-guest-assembly-receipt-v4" if lock["schema"] == ASSEMBLY_V4 else RECEIPT_V3), "runner_stage_schema": stage_runner.SCOPED_SCHEMA,
            "runner_stage_lock_sha256": lock["runner_stage_lock_sha256"],
            "runner_layout_version": lock["runner_layout_version"], "image_profile": lock["image_profile"],
            "payload_bytes": plan["payload_bytes"], "rootfs_members": plan["rootfs_members"]}


def verify_runner_link(root, name, literal, parts):
    with staged_parent(root, name, parts) as (parent, leaf):
        before = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        need(stat.S_ISLNK(before.st_mode) and before.st_nlink == 1 and
             os.readlink(leaf, dir_fd=parent) == literal, "staged runner link mismatch")
        after = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        def identity(st):
            return st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_size, st.st_ctime_ns
        need(identity(before) == identity(after), "staged runner link changed")


def assemble(staged, destination, lock_bytes, expected_lock_sha, expected_commit, *,
             stage_lock_bytes=None, expected_stage_lock_sha=None):
    if stage_lock_bytes is not None or expected_stage_lock_sha is not None:
        need(type(lock_bytes) is bytes and 0 < len(lock_bytes) <= MAX_LOCK_BYTES, "invalid v3 assembly lock length")
    need(SHA.fullmatch(expected_lock_sha) and digest(lock_bytes) == expected_lock_sha, "unapproved lock digest")
    lock = decode(lock_bytes)
    if type(lock) is dict and lock.get("schema") in VERSIONED_ASSEMBLIES:
        need(pinned_hash(expected_lock_sha), "unapproved v3 assembly lock")
        plan = prepare_v3(lock, stage_lock_bytes, expected_stage_lock_sha, expected_commit)
        files = [(name, int(f["mode"], 8), f["sha256"]) for name, f in sorted(plan["regular"].items())]
        links = plan["os_links"] | plan["runner_links"]
        publish_assembly(staged, destination, lock, expected_lock_sha, expected_commit, files,
                         plan["directories"], links, set(plan["regular"]), set(plan["directories"]), plan=plan)
        return
    need(stage_lock_bytes is None and expected_stage_lock_sha is None, "runner stage lock is only valid for assembly v3")
    checked_shape(lock, ("schema", "commit", "architecture", "epoch", "runner_release", "runner_uid", "runner_gid", "runner_bundle_sha256", "input_digests", "files"))
    need(lock["schema"] == "protected-guest-assembly-v1" and re.fullmatch(r"[0-9a-f]{40}", expected_commit)
         and lock["commit"] == expected_commit, "unapproved source revision")
    arch, epoch = lock["architecture"], lock["epoch"]
    need(type(arch) is str and arch in ARCH and type(epoch) is int and 0 < epoch <= 0x7fffffff, "invalid image metadata")
    need(type(lock["runner_release"]) is str and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", lock["runner_release"]), "unreviewed runner release")
    need(all(type(lock[k]) is int and 0 < lock[k] < 65535 for k in ("runner_uid", "runner_gid")), "invalid non-root runner identity")
    pins = lock["input_digests"]
    checked_shape(pins, ("base_rootfs", "runner_archive", "go_toolchain"))
    need(all(type(v) is str and SHA.fullmatch(v) and v != "0" * 64 for v in pins.values()), "missing provenance pin")
    rows = lock["files"]
    need(type(rows) is dict and {INIT, LISTENER, LISTENER_DLL} <= rows.keys() and 2 <= len(rows) <= 12000, "incomplete staged inventory")
    links, regular, inventory_dirs = {}, {}, set()
    for name, fact in rows.items():
        rel = member_path(name)
        inventory_dirs.update(parent.as_posix() for parent in rel.parents if parent != PurePosixPath("."))
        runner_member = name == RUNNER_ROOT or name.startswith(RUNNER_ROOT + "/")
        if runner_member:
            asset = name.removeprefix(RUNNER_ROOT + "/")
            need(asset.startswith(("bin/", "externals/")), "runner inventory permits only bin/ and externals/")
            need(type(fact) is dict and set(fact) == {"sha256", "mode"}, "runner assets must be pinned regular files")
        if type(fact) is dict and set(fact) == {"target"}:
            need(name != INIT, "protected init must be a pinned regular file")
            links[name] = fact["target"]
        else:
            checked_shape(fact, ("sha256", "mode"))
            regular[name] = fact
    need(not (set(regular) & inventory_dirs), "file is an inventoried path ancestor")
    assets = {k.removeprefix(RUNNER_ROOT + "/"): v["sha256"] for k, v in regular.items() if k.startswith(RUNNER_ROOT + "/")}
    bundle = digest(json.dumps(assets, sort_keys=True, separators=(",", ":")).encode())
    need(bundle == lock["runner_bundle_sha256"], "runner descriptor bundle mismatch")
    files = []
    for name, fact in sorted(regular.items()):
        needed = fact["sha256"]
        need(type(needed) is str and SHA.fullmatch(needed) and fact["mode"] in ("0444", "0555"), "invalid file descriptor")
        files.append((name, int(fact["mode"], 8), needed))
    dirs = {parent.as_posix(): 0o755 for name in regular
            for parent in member_path(name).parents if parent != PurePosixPath(".")}
    rootfs_dirs = dirs | DEFAULT_DIRS
    publish_assembly(staged, destination, lock, expected_lock_sha, expected_commit, files,
                     rootfs_dirs, links, set(regular), inventory_dirs)


def publish_assembly(staged, destination, lock, expected_lock_sha, expected_commit, files,
                     rootfs_dirs, links, regular, inventory_dirs, *, plan=None):
    arch, epoch = lock["architecture"], lock["epoch"]
    metadata = (json.dumps({"architecture": arch, "creation_date": epoch,
                            "properties": {"description": "Unqualified protected runner fixture"}},
                           sort_keys=True, separators=(",", ":")) + "\n").encode()
    if os.path.lexists(destination):
        raise FileExistsError(destination)
    # Write to one private directory on the destination filesystem. An
    # invalid or changed source must not leave a visible partial archive.
    root = os.open(staged, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        need(not os.fstat(root).st_mode & 0o022, "unsafe staged root")
        os_links = links if plan is None else plan["os_links"]
        verify_links(root, os_links, regular, inventory_dirs, forbid_runner=plan is not None)
        with tempfile.TemporaryDirectory(prefix=".protected-assemble-", dir=destination.parent) as directory:
            pending = Path(directory)
            rootfs_archive(pending / "rootfs.tar", epoch, root, files, rootfs_dirs.items(), links.items(), arch,
                          plan=plan, profile=lock.get("image_profile"))
            with tarfile.open(pending / "metadata.tar", "x", format=tarfile.USTAR_FORMAT) as tar:
                add(tar, "metadata.yaml", epoch, 0o444, io.BytesIO(metadata), len(metadata))
            receipt = {"source_commit": expected_commit, "reviewed_lock_sha256": expected_lock_sha,
                       "input_digests": lock["input_digests"], "init_sha256": lock["files"][INIT]["sha256"],
                       "runner_release": lock["runner_release"], "runner_uid": lock["runner_uid"],
                       "runner_gid": lock["runner_gid"], "runner_bundle_sha256": lock["runner_bundle_sha256"],
                       "rootfs_sha256": file_digest(pending / "rootfs.tar"),
                       "metadata_sha256": file_digest(pending / "metadata.tar"),
                       "boot_qualified": False, "vendor_signature_verified_by_builder": False}
            if plan is not None:
                receipt.update(v3_receipt_fields(lock, plan))
            with (pending / "assembly-receipt.json").open("x") as f:
                f.write(json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n")
            # Exclusive creation closes the race after the early existence
            # check; the receipt appears last, only after both tar files.
            destination.mkdir(mode=0o700, exist_ok=False)
            for name in ("rootfs.tar", "metadata.tar", "assembly-receipt.json"):
                (pending / name).rename(destination / name)
    finally:
        os.close(root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("staged", "destination", "lock", "expected-lock-sha256", "expected-commit"):
        parser.add_argument("--" + option, required=True)
    parser.add_argument("--runner-stage-lock", help="assembly v3 or v4: separately reviewed stage-v3 lock")
    parser.add_argument("--expected-runner-stage-lock-sha256", help="expected stage lock SHA-256 from independent review")
    args = parser.parse_args()
    try:
        if args.runner_stage_lock is not None or args.expected_runner_stage_lock_sha256 is not None:
            data = read_stage_lock(args.lock, "assembly lock")
        else:
            with open(args.lock, "rb") as f:
                data = f.read(MAX_LOCK_BYTES + 1)
            need(len(data) <= MAX_LOCK_BYTES, "lock too large")
        stage_data = None if args.runner_stage_lock is None else read_stage_lock(args.runner_stage_lock)
        assemble(Path(args.staged), Path(args.destination), data, args.expected_lock_sha256, args.expected_commit,
                 stage_lock_bytes=stage_data, expected_stage_lock_sha=args.expected_runner_stage_lock_sha256)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.exit(1, f"Assembly refused: {exc}\n")


if __name__ == "__main__":
    main()

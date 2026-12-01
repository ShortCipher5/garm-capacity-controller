"""Assemble a deterministic, unsigned Incus guest from reviewed staged bytes."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile

INIT = "usr/lib/garm-capacity/protected-init"
RUNNER_ROOT = "opt/actions-runner"
LISTENER = RUNNER_ROOT + "/bin/Runner.Listener"
LISTENER_DLL = LISTENER + ".dll"
SHA = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[A-Za-z0-9._+-]+")
ARCH = {"x86_64": (62, 2), "aarch64": (183, 2)}
MAX_FILE = 1 << 29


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


def read_staged(root, name, mode, expected):
    parts = member_path(name).parts
    # Each component is opened beneath held directory descriptors, never
    # through a symlink. This check is not an upstream signature verifier.
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            st = os.fstat(fd)
            need(not st.st_mode & 0o022, "writable staged ancestor")
        f = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(f, "rb") as stream:
            st = os.fstat(stream.fileno())
            need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size <= MAX_FILE
                 and stat.S_IMODE(st.st_mode) == mode and not os.listxattr(stream.fileno()), "unsafe staged file")
            data = stream.read(MAX_FILE + 1)
            need(len(data) == st.st_size and digest(data) == expected, "staged hash or size mismatch")
            return data
    finally:
        os.close(fd)


def verify_links(staged, links, regular, directories):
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
        edges[name] = member_path("/".join(parent + pieces)).as_posix()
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
    for name, target in links.items():
        parts = member_path(name).parts
        fd = os.open(staged, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in parts[:-1]:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
                need(not os.fstat(fd).st_mode & 0o022, "writable staged ancestor")
            need(os.readlink(parts[-1], dir_fd=fd) == target, "staged link target mismatch")
        finally:
            os.close(fd)


def elf_bytes(data, arch):
    machine, elf_class = ARCH[arch]
    return (len(data) >= 64 and data[:4] == b"\x7fELF" and data[4:7] == bytes((elf_class, 1, 1))
            and int.from_bytes(data[16:18], "little") in (2, 3)
            and int.from_bytes(data[18:20], "little") == machine)


def add(tar, name, epoch, mode, payload=None):
    obj = tarfile.TarInfo(name)
    obj.uid = obj.gid = 0
    obj.uname = obj.gname = "root"
    obj.mtime, obj.mode = epoch, mode
    if payload is None:
        obj.type = tarfile.DIRTYPE
        tar.addfile(obj)
    else:
        obj.size = len(payload)
        tar.addfile(obj, io.BytesIO(payload))


def archive(path, epoch, files, directories=(), links=()):
    with tarfile.open(path, "x", format=tarfile.USTAR_FORMAT) as tar:
        for name, mode in sorted(directories):
            add(tar, name, epoch, mode)
        for name, mode, data in files:
            add(tar, name, epoch, mode, data)
        for name, target in sorted(links):
            obj = tarfile.TarInfo(name)
            obj.type, obj.linkname = tarfile.SYMTYPE, target
            obj.uid = obj.gid = 0
            obj.uname = obj.gname = "root"
            obj.mtime, obj.mode = epoch, 0o777
            tar.addfile(obj)


def assemble(staged, destination, lock_bytes, expected_lock_sha, expected_commit):
    need(SHA.fullmatch(expected_lock_sha) and digest(lock_bytes) == expected_lock_sha, "unapproved lock digest")
    lock = decode(lock_bytes)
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
    need(staged.is_dir() and not staged.is_symlink() and not staged.stat().st_mode & 0o022, "unsafe staged root")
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
    verify_links(staged, links, set(regular), inventory_dirs)
    assets = {k.removeprefix(RUNNER_ROOT + "/"): v["sha256"] for k, v in regular.items() if k.startswith(RUNNER_ROOT + "/")}
    bundle = digest(json.dumps(assets, sort_keys=True, separators=(",", ":")).encode())
    need(bundle == lock["runner_bundle_sha256"], "runner descriptor bundle mismatch")
    dirs = {}
    files = []
    total = 0
    for name, fact in sorted(regular.items()):
        rel = member_path(name)
        checked_shape(fact, ("sha256", "mode"))
        needed = fact["sha256"]
        need(type(needed) is str and SHA.fullmatch(needed) and fact["mode"] in ("0444", "0555"), "invalid file descriptor")
        mode = int(fact["mode"], 8)
        data = read_staged(staged, name, mode, needed)
        total += len(data)
        need(total <= MAX_FILE, "staged payload exceeds aggregate limit")
        if name in (INIT, LISTENER):
            need(mode == 0o555 and elf_bytes(data, arch), "entrypoint is not a pinned executable for target architecture")
        for parent in rel.parents:
            if parent != PurePosixPath("."):
                dirs[parent.as_posix()] = 0o755
        files.append((name, mode, data))
    rootfs_dirs = dirs | {"dev": 0o755, "proc": 0o755, "sys": 0o755, "run": 0o755, "tmp": 0o1777}
    metadata = (json.dumps({"architecture": arch, "creation_date": epoch,
                            "properties": {"description": "Unqualified protected runner fixture"}},
                           sort_keys=True, separators=(",", ":")) + "\n").encode()
    destination.mkdir(mode=0o700, exist_ok=False)
    archive(destination / "rootfs.tar", epoch, files, rootfs_dirs.items(), links.items())
    archive(destination / "metadata.tar", epoch, [("metadata.yaml", 0o444, metadata)])
    receipt = {"source_commit": expected_commit, "reviewed_lock_sha256": expected_lock_sha,
               "input_digests": pins, "init_sha256": rows[INIT]["sha256"], "runner_release": lock["runner_release"],
               "runner_uid": lock["runner_uid"], "runner_gid": lock["runner_gid"], "runner_bundle_sha256": bundle,
               "rootfs_sha256": file_digest(destination / "rootfs.tar"),
               "metadata_sha256": file_digest(destination / "metadata.tar"),
               "boot_qualified": False, "vendor_signature_verified_by_builder": False}
    with (destination / "assembly-receipt.json").open("x") as f:
        f.write(json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("staged", "destination", "lock", "expected-lock-sha256", "expected-commit"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args()
    try:
        with open(args.lock, "rb") as f:
            data = f.read(4 * 1024 * 1024 + 1)
        need(len(data) <= 4 * 1024 * 1024, "lock too large")
        assemble(Path(args.staged), Path(args.destination), data, args.expected_lock_sha256, args.expected_commit)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.exit(1, f"Assembly refused: {exc}\n")


if __name__ == "__main__":
    main()

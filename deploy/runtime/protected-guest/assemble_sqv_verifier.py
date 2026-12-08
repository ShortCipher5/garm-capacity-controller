"""Build the reviewed, offline-only sqv runtime rootfs.tar. No launch API.

Both SHA-256 expectations come from independent review, not from this builder.
The private, owner-controlled staging and output directories and every pathname
ancestor must be trusted and stable for the call, with no competing writer.
This only no-follows the final directory component. Archive/package metadata is evidence carried by the review
manifest; this builder neither downloads packages nor verifies vendor signatures.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

import assemble

SCHEMA = "sqv-verifier-rootfs-v1"
MAX_MANIFEST = 16384
MAX_FILE = 8 << 20
MAX_PAYLOAD = 16 << 20
ARCH = "amd64"
DIRS = {"bin": 0o555, "lib": 0o555}
# (package, final tar mode). The executable uses the explicit staged loader
# at /lib/ld-linux-x86-64.so.2 in a separate reviewed launch design.
FILES = {
    "bin/sqv": ("sqv", 0o555),
    "lib/ld-linux-x86-64.so.2": ("libc6", 0o555),
    "lib/libc.so.6": ("libc6", 0o444),
    "lib/libgcc_s.so.1": ("libgcc-s1", 0o444),
    "lib/libgmp.so.10.5.0": ("libgmp10", 0o444),
    "lib/libhogweed.so.6.10": ("libhogweed6t64", 0o444),
    "lib/libnettle.so.8.10": ("libnettle8t64", 0o444),
}
# Each aliases the exact already inventoried file, not a link chain.
LINKS = {
    "lib/libgmp.so.10": "libgmp.so.10.5.0",
    "lib/libhogweed.so.6": "libhogweed.so.6.10",
    "lib/libnettle.so.8": "libnettle.so.8.10",
}
PACKAGES = {
    "sqv": ("forky", "1.5.0-1", "pool/main/r/rust-sequoia-sqv/sqv_1.5.0-1_amd64.deb"),
    "libc6": ("trixie", "2.41-12+deb13u5", "pool/main/g/glibc/libc6_2.41-12+deb13u5_amd64.deb"),
    "libgcc-s1": ("trixie", "14.2.0-19", "pool/main/g/gcc-14/libgcc-s1_14.2.0-19_amd64.deb"),
    "libgmp10": ("trixie", "2:6.3.0+dfsg-3", "pool/main/g/gmp/libgmp10_6.3.0+dfsg-3_amd64.deb"),
    "libhogweed6t64": ("trixie", "3.10.1-1", "pool/main/n/nettle/libhogweed6t64_3.10.1-1_amd64.deb"),
    "libnettle8t64": ("trixie", "3.10.1-1", "pool/main/n/nettle/libnettle8t64_3.10.1-1_amd64.deb"),
}
need = assemble.need


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def _positive_size(value, maximum):
    return type(value) is int and 0 < value <= maximum


def _shape(value, keys):
    return type(value) is dict and set(value) == set(keys)


def _manifest(raw, pin):
    need(type(raw) is bytes and len(raw) <= MAX_MANIFEST and assemble.pinned_hash(pin)
         and hashlib.sha256(raw).hexdigest() == pin, "manifest digest or size mismatch")
    value = assemble.decode(raw)
    need(canonical(value) == raw and _shape(value, ("schema", "os", "arch", "packages", "entries"))
         and value["schema"] == SCHEMA and value["os"] == "linux" and value["arch"] == ARCH,
         "invalid canonical verifier manifest")
    packages = value["packages"]
    need(_shape(packages, PACKAGES), "unexpected package inventory")
    for name, (suite, version, archive) in PACKAGES.items():
        pkg = packages[name]
        need(_shape(pkg, ("suite", "version", "archive", "size", "sha256"))
             and (pkg["suite"], pkg["version"], pkg["archive"]) == (suite, version, archive)
             and _positive_size(pkg["size"], MAX_FILE)
             and assemble.pinned_hash(pkg["sha256"]), "invalid package pin")
    entries = value["entries"]
    need(_shape(entries, set(DIRS) | set(FILES) | set(LINKS)), "unexpected verifier path inventory")
    for path, mode in DIRS.items():
        need(entries[path] == {"type": "dir", "mode": mode}
             and type(entries[path]["mode"]) is int, "invalid directory entry")
    for path, target in LINKS.items():
        need(entries[path] == {"type": "symlink", "mode": 0o777, "target": target}
             and type(entries[path]["mode"]) is int,
             "invalid alias entry")
    for path, (package, mode) in FILES.items():
        entry = entries[path]
        need(_shape(entry, ("type", "mode", "package", "size", "sha256"))
             and entry["type"] == "file" and type(entry["mode"]) is int and entry["mode"] == mode
             and entry["package"] == package and _positive_size(entry["size"], MAX_FILE)
             and assemble.pinned_hash(entry["sha256"]), "invalid file entry")
    need(sum(entries[path]["size"] for path in FILES) <= MAX_PAYLOAD, "payload too large")
    return entries


def _identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink, s.st_size, s.st_ctime_ns)


def _mount(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        matches = [line.split()[1] for line in info if line.startswith("mnt_id:")]
    need(len(matches) == 1 and matches[0].isdigit(), "cannot verify staged mount identity")
    return matches[0]


@contextmanager
def _open_owned_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        s = os.fstat(fd)
        need(s.st_uid == os.geteuid() and not s.st_mode & 0o022,
             "directory must be owned and not group/world writable")
        yield fd
    finally:
        os.close(fd)


def _inventory(root, entries):
    """Observe exact shape and mount custody relative to the same held root."""
    snapshot = {}
    root_mount = _mount(root)

    def visit(fd, prefix=""):
        before = _identity(os.fstat(fd))
        need(_mount(fd) == root_mount, "staged directory crosses mount")
        expected = {p[len(prefix):] for p in entries
                    if p.startswith(prefix) and "/" not in p[len(prefix):]}
        need(set(os.listdir(fd)) == expected, "staged entries differ from manifest")
        for name in sorted(expected):
            path = prefix + name
            entry = entries[path]
            item_fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            try:
                meta = os.fstat(item_fd)
                need(meta.st_uid == os.geteuid() and _mount(item_fd) == root_mount,
                     "staged item crosses owner or mount")
                if entry["type"] == "dir":
                    need(stat.S_ISDIR(meta.st_mode) and stat.S_IMODE(meta.st_mode) == entry["mode"],
                         "staged directory mismatch")
                    child = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=item_fd)
                    try:
                        visit(child, path + "/")
                    finally:
                        os.close(child)
                elif entry["type"] == "symlink":
                    need(stat.S_ISLNK(meta.st_mode) and os.readlink("", dir_fd=item_fd) == entry["target"],
                         "staged alias mismatch")
                else:
                    need(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1
                         and meta.st_size == entry["size"] and stat.S_IMODE(meta.st_mode) == entry["mode"],
                         "staged regular file mismatch")
                snapshot[path] = _identity(meta)
            finally:
                os.close(item_fd)
        need(_identity(os.fstat(fd)) == before, "staged directory changed during inventory")
        snapshot[prefix] = before

    visit(root)
    return snapshot


def _digest_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build(source, destination, manifest_bytes, manifest_sha256, archive_sha256):
    """Exclusively publish one canonical raw USTAR archive after exact comparison.

    No image is written at the destination on validation or digest failure.
    The exclusive link commits publication. If subsequent temp cleanup fails,
    verify the destination against the reviewed digest before any retry.
    Keep output as offline evidence only; never treat it as executable approval.
    """
    need(assemble.pinned_hash(archive_sha256), "missing reviewed archive digest")
    entries = _manifest(manifest_bytes, manifest_sha256)
    destination = Path(destination)
    need(destination.name not in ("", ".", ".."), "invalid archive destination")
    need(destination.name == "rootfs.tar", "archive must be named rootfs.tar")
    with _open_owned_directory(source) as root, _open_owned_directory(destination.parent) as out:
        source_meta, dest_meta = os.fstat(root), os.fstat(out)
        need((source_meta.st_dev, source_meta.st_ino) != (dest_meta.st_dev, dest_meta.st_ino),
             "output must not be the staged tree")
        snapshot = _inventory(root, entries)
        for path in sorted(FILES):
            with assemble.open_staged(root, path, entries[path]["mode"], limit=MAX_FILE) as (stream, info):
                need(_identity(info) == snapshot[path]
                     and assemble.elf_bytes(stream.read(64), "x86_64"),
                     "staged file is not the reviewed architecture")
        plan = {
            "parts": {path: assemble.member_path(path).parts for path in FILES},
            "regular": {path: entries[path] for path in FILES},
            "runner_links": set(),
        }
        files = [(path, entries[path]["mode"], entries[path]["sha256"]) for path in sorted(FILES)]
        with tempfile.TemporaryDirectory(prefix=".sqv-rootfs-", dir=f"/proc/self/fd/{out}") as private:
            archive = Path(private) / "rootfs.tar"
            assemble.rootfs_archive(
                archive, 0, root, files, sorted(DIRS.items()), sorted(LINKS.items()), "x86_64", plan=plan,
                profile={"max_file_bytes": MAX_FILE, "max_payload_bytes": MAX_PAYLOAD},
            )
            need(_inventory(root, entries) == snapshot, "staged tree changed while packaging")
            need(_digest_file(archive) == archive_sha256, "archive digest does not match review")
            archive.chmod(0o400)
            os.link(archive, destination.name, dst_dir_fd=out, follow_symlinks=False)
    return archive_sha256

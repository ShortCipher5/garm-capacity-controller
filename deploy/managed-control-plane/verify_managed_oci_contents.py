"""Offline verifier for the exact managed BuildKit OCI format. No import or launch."""
import argparse
from dataclasses import dataclass
import gzip
import hashlib
import json
import os
import stat
import struct
import tarfile
import zlib

from inspect_buildx_oci import check_physical_records, inspect_archive, require

MAX_LAYER = 512 * 1024**2
MAX_TOTAL = 1024 * 1024**2
MAX_ENTRIES = 65_536
MAX_NAME = 512
MAX_PREFIX = 64 * 1024
ROLE_PATH = {
    "gateway": "usr/local/bin/capacity-gateway",
    "stock-ingress": "usr/local/bin/capacity-stock-ingress",
}


@dataclass(frozen=True)
class Entry:
    kind: str
    mode: int
    target: str = ""
    sha256: str = ""
    elf_valid: bool = False
    interpreter: str | None = None
    uid: int | None = None
    gid: int | None = None


def path_parts(name):
    require(name.isascii() and len(name) <= MAX_NAME and
            all(32 <= ord(c) < 127 and c != "\\" for c in name))
    while name.startswith("./"):
        name = name[2:]
    parts = name.rstrip("/").split("/")
    require(parts != [""] and all(p not in ("", ".", "..") for p in parts))
    return "/".join(parts)


class LayerStream:
    def __init__(self, reader, limit):
        self.reader = reader
        self.limit = limit
        self.size = 0
        self.sha = hashlib.sha256()

    def read(self, n):
        require(0 <= n <= self.limit - self.size + 1)
        data = self.reader.read(n)
        self.size += len(data)
        require(self.size <= self.limit)
        self.sha.update(data)
        return data

    def exact(self, n):
        data = self.read(n)
        require(len(data) == n)
        return data


def file_entry(raw, mode, size, uid, gid):
    sha = hashlib.sha256()
    first = raw.exact(min(size, MAX_PREFIX))
    sha.update(first)
    left = size - len(first)
    while left:
        chunk = raw.exact(min(left, 1024**2))
        sha.update(chunk)
        left -= len(chunk)
    interpreter = None
    valid = False
    if first.startswith(b"\x7fELF") and mode & 0o111:
        try:
            interpreter = parse_elf(first, size)
            valid = True
        except (ValueError, struct.error):
            pass  # Other rootfs files need not be matching executables.
    return Entry("file", mode, sha256=sha.hexdigest(),
                 elf_valid=valid, interpreter=interpreter, uid=uid, gid=gid)


def parse_layer(blob, limit):
    entries = {}
    whiteouts = set()
    opaques = set()
    with gzip.GzipFile(fileobj=blob, mode="rb") as uncompressed:
        raw = LayerStream(uncompressed, limit)
        for _ in range(MAX_ENTRIES + 1):
            raw_header = raw.exact(512)
            if not any(raw_header):
                require(not any(raw.exact(512)))
                while data := raw.read(min(1024**2, raw.limit - raw.size + 1)):
                    require(not any(data))
                require(raw.size % 512 == 0)
                return entries, whiteouts, opaques, raw.sha.hexdigest(), raw.size
            # Permit only the conventional plain ustar/GNU record types;
            # reject PAX, sparse and long-name extension headers before reading payload.
            require(raw_header[156:157] in (b"0", b"\0", b"1", b"2", b"5"))
            header = tarfile.TarInfo.frombuf(raw_header, "ascii", "strict")
            require(0 <= header.size <= raw.limit - raw.size and not header.issparse())
            require(0 <= header.uid < (1 << 32) - 1 and 0 <= header.gid < (1 << 32) - 1
                    and 0 <= header.mode <= 0o7777)
            if header.name in (".", "./") and header.isdir():
                require(header.size == 0 and "" not in entries)
                entries[""] = Entry("directory", header.mode, uid=header.uid, gid=header.gid)
                continue
            name = path_parts(header.name)
            parent, _, leaf = name.rpartition("/")
            if leaf.startswith(".wh."):
                require(header.isfile() and header.size == 0)
                if leaf == ".wh..wh..opq":
                    require(parent not in opaques)
                    opaques.add(parent)
                else:
                    victim = leaf[4:]
                    require(victim not in ("", ".", ".."))
                    path = parent + "/" + victim if parent else victim
                    require(path not in whiteouts)
                    whiteouts.add(path)
                continue
            require(name not in entries)
            if header.isfile():
                entry = file_entry(raw, header.mode, header.size, header.uid, header.gid)
                require(not any(raw.exact((-header.size) % 512)))
            else:
                require(header.size == 0)
                if header.isdir():
                    entry = Entry("directory", header.mode, uid=header.uid, gid=header.gid)
                elif header.islnk():
                    entry = Entry("hardlink", header.mode, path_parts(header.linkname))
                else:
                    require(header.issym() and header.linkname and
                            len(header.linkname) <= MAX_NAME and header.linkname.isascii() and
                            all(32 <= ord(c) < 127 and c != "\\" for c in header.linkname))
                    entry = Entry("symlink", header.mode, header.linkname)
            entries[name] = entry
    raise ValueError("too many layer entries")


def apply_layer(fs, entries, whiteouts, opaques):
    # Layer deletions mask lower entries only, regardless of tar record order.
    for path in tuple(fs):
        if path == "":
            continue  # Root opacity hides children, not the root metadata.
        parts = path.split("/")
        if (path in whiteouts or "" in opaques or any(
            (prefix := "/".join(parts[:count])) in whiteouts or prefix in opaques
            for count in range(1, len(parts))
        )):
            del fs[path]
    occupied_prefixes = {path.rpartition("/")[0] for path in (fs.keys() | entries.keys())}
    for path, entry in entries.items():
        parts = path.split("/")
        for count in range(1, len(parts)):
            parent = "/".join(parts[:count])
            value = fs.setdefault(parent, Entry("directory", 0o755))
            require(value.kind == "directory")
        if entry.kind == "hardlink":
            # Existing exact regular target only; no deferred or symlink alias.
            target = fs.get(entry.target)
            require(target is not None and target.kind == "file")
            entry = target
        # Require explicit OCI whiteouts before replacing a nonempty
        # directory by another type; reject ambiguous implicit replacement.
        if entry.kind != "directory":
            require(path not in occupied_prefixes)
        fs[path] = entry
        require(len(fs) <= MAX_ENTRIES)


def role_search_or_execute(entry, uid, gid):
    # Use precisely one class, just as DAC does. Falling back to other+x
    # for a matching owner or group would accept an inaccessible path.
    require(entry.uid is not None and entry.gid is not None)
    mask = 0o100 if uid == entry.uid else 0o010 if gid == entry.gid else 0o001
    require(entry.mode & mask)


def resolve(fs, path, uid, gid):
    root = fs.get("")
    if root is not None:
        require(root.kind == "directory")
        role_search_or_execute(root, uid, gid)

    pending = path.split("/")
    parts = []
    links = 0
    entry = None
    while pending:
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            require(parts)
            parts.pop()
            continue
        entry = fs.get("/".join((*parts, part)))
        require(entry is not None)
        if entry.kind == "symlink":
            links += 1
            require(links <= 16)
            if entry.target.startswith("/"):
                parts = []
            pending = entry.target.split("/") + pending
        else:
            if pending:
                require(entry.kind == "directory")
                role_search_or_execute(entry, uid, gid)
            parts.append(part)
    require(parts)
    final = "/".join(parts)
    return final, fs.get(final)


def parse_elf(data, file_size):
    require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01")
    (_, kind, machine, version, entry, phoff, _shoff, _flags, ehsize,
     phsize, phnum, _shsize, _shnum, _str) = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    require(kind in (2, 3) and machine == 62 and version == 1 and ehsize == 64 and
            phsize == 56 and 0 < phnum <= 256 and 64 <= phoff <= len(data) - phnum * phsize)
    require(entry != 0)
    found = None
    executable_entry = 0
    for index in range(phnum):
        typ, flags, offset, vaddr, _paddr, size, memsz, align = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + index * phsize)
        require(size == 0 or (offset <= file_size and size <= file_size - offset))
        if typ == 1:  # PT_LOAD; entry must be in executable *file-backed* bytes.
            require(offset <= file_size and size <= memsz and memsz <= (1 << 64) - vaddr)
            if align > 1:
                require((align & (align - 1)) == 0 and offset % align == vaddr % align)
            if flags & 1 and vaddr <= entry < vaddr + size:
                executable_entry += 1
        if typ != 3:
            continue
        require(found is None and 2 < size <= MAX_NAME and offset <= len(data) - size)
        raw = data[offset:offset + size]
        require(raw.startswith(b"/") and raw.endswith(b"\0") and b"\0" not in raw[:-1])
        found = "/" + path_parts(raw[1:-1].decode("ascii"))
    require(executable_entry == 1)
    return found


def verify_contents(path, target):
    envelope = inspect_archive(path, target)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size == envelope["bytes"])
        require(hashlib.file_digest(stream, "sha256").hexdigest() == envelope["archive_sha256"])
        check_physical_records(stream, before.st_size)
        with tarfile.open(fileobj=stream, mode="r:") as archive:
            def blob_for(digest):
                return archive.extractfile("blobs/sha256/" + digest[7:])

            def document(digest):
                with blob_for(digest) as blob:
                    data = blob.read(1024**2 + 1)
                    require(len(data) <= 1024**2 and hashlib.sha256(data).hexdigest() == digest[7:])
                    return json.loads(data)

            manifest = document(envelope["manifest_digest"])
            config = document(envelope["config_digest"])
            fs = {}
            total = 0
            for layer, diff in zip(manifest["layers"], config["rootfs"]["diff_ids"], strict=True):
                with blob_for(layer["digest"]) as blob:
                    records, removed, opaque, measured_diff, unpacked = parse_layer(
                        blob, min(MAX_LAYER, MAX_TOTAL - total))
                require(diff == "sha256:" + measured_diff)
                total += unpacked
                apply_layer(fs, records, removed, opaque)
        after = os.fstat(fd)
        require(all(getattr(before, field) == getattr(after, field) for field in
                    ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")))
    requested = ROLE_PATH[target]
    # The upload inspector already required the exact numeric role User.
    uid, gid = map(int, config["config"]["User"].split(":"))
    actual, executable = resolve(fs, requested, uid, gid)
    require(actual == requested and executable is not None and executable.elf_valid
            and not executable.mode & 0o6000)
    role_search_or_execute(executable, uid, gid)
    interpreter = executable.interpreter
    loader = None
    if interpreter:
        _, loader = resolve(fs, interpreter[1:], uid, gid)
        require(loader is not None and loader.elf_valid and loader.interpreter is None
                and not loader.mode & 0o6000)
        role_search_or_execute(loader, uid, gid)
    return {**envelope, "diffids_verified": True, "role_executable_path": "/" + requested,
            "role_executable_sha256": executable.sha256, "elf_interpreter": interpreter,
            "interpreter_sha256": loader.sha256 if loader else None,
            "stored_elf_structure_verified": True,
            # These are stored path checks, not a claim about the runtime mount root or effective identity.
            "stored_numeric_role_nonroot_dac_verified": True,
            "stored_root_directory_dac_checked": "" in fs,
            "effective_role_access_verified": False,
            "executable_runtime_verified": False, "dynamic_libraries_verified": False,
            "deployment_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("--target", required=True, choices=sorted(ROLE_PATH))
    args = parser.parse_args()
    try:
        print(json.dumps(verify_contents(args.archive, args.target), sort_keys=True))
    except (OSError, ValueError, tarfile.TarError, EOFError, RecursionError, struct.error, zlib.error):
        parser.exit(1, "Managed OCI content inspection refused\n")


if __name__ == "__main__":
    main()

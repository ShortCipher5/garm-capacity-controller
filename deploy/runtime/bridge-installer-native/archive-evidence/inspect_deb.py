"""Report bounded archive-declared Debian prerequisite evidence, not effects."""
import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "protected-guest"))
from debian_package_bytes import _CONTROL_TAR_MAX, _CONTROL_XZ_MEMORY, _verify_control

PACKAGE = "dnsmasq-base"
ARCH = "amd64"
DEB_MAX = 64 << 20
CONTROL_MAX = _CONTROL_TAR_MAX
DATA_MAX = 128 << 20
XZ_MEM = 64 << 20
MAX_FILES = 2048
AR = b"!<arch>\n"
BLOCK = 512
SCRIPTS = {"preinst", "postinst", "prerm", "postrm", "config"}
CONTROL_NAMES = SCRIPTS | {"control", "conffiles", "md5sums", "triggers", "shlibs", "symbols", "templates"}
TRIGGER_ACTIONS = {"interest", "interest-await", "interest-noawait", "activate", "activate-await", "activate-noawait"}


def require(ok):
    if not ok:
        raise ValueError("unsupported or ambiguous reviewed archive evidence")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def descriptor_identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def held_exact_bytes(fd, size, expected):
    # Borrow one stable read-only fd. Never resolve a member pathname or
    # consume the caller's offset. A hash mismatch or snapshot drift refuses.
    import fcntl
    before = os.fstat(fd)
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    require((flags & (os.O_ACCMODE | getattr(os, "O_PATH", 0))) == os.O_RDONLY and
            stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
            before.st_uid in (0, os.geteuid()) and before.st_mode & 0o022 == 0 and before.st_size == size)
    out = bytearray()
    while len(out) < size:
        data = os.pread(fd, min(size - len(out), 1 << 20), len(out))
        require(data)
        out.extend(data)
    require(not os.pread(fd, 1, size) and sha(out) == expected and
            descriptor_identity(before) == descriptor_identity(os.fstat(fd)))
    return out


def ar_members(raw):
    require(raw[:len(AR)] == AR)
    offset = len(AR)
    members = []
    for name in (b"debian-binary", b"control.tar.xz", b"data.tar.xz"):
        h = bytes(raw[offset:offset + 60])
        require(len(h) == 60 and h[58:] == b"`\n" and
                h[:16].rstrip(b" ").removesuffix(b"/") == name and
                all(re.fullmatch(rb"(?:0|[1-9][0-9]*) *", h[a:b])
                    for a, b in ((16, 28), (28, 34), (34, 40), (48, 58))) and
                re.fullmatch(rb"[0-7]+ *", h[40:48]))
        length = int(h[48:58])
        start = offset + 60
        stop = start + length
        require(0 < length and stop + (length % 2) <= len(raw))
        members.append(memoryview(raw)[start:stop])
        offset = stop + length % 2
        require(offset == stop or raw[stop:offset] == b"\n")
    require(offset == len(raw) and members[0] == b"2.0\n")
    return members[1], members[2]


def xz(raw, limit, *, memory=XZ_MEM):
    d = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=memory)
    value = d.decompress(raw, max_length=limit + 1)
    require(len(value) <= limit and d.eof and not d.unused_data and d.check in
            (lzma.CHECK_CRC32, lzma.CHECK_CRC64, lzma.CHECK_SHA256))
    return value


def path(name, *, directory=False):
    if name in (".", "./"):
        require(directory)
        return ""
    if name.startswith("./"):
        name = name[2:]
    if directory and name.endswith("/"):
        name = name[:-1]
    components = name.split("/")
    require(len(name) <= 255 and all(
        re.fullmatch(r"[A-Za-z0-9_.+@=-]{1,100}", part, re.ASCII) and part not in (".", "..")
        for part in components))
    return name


def tar_text(raw):
    text, _, padding = raw.partition(b"\0")
    require(not any(padding))
    return text.decode("ascii", "strict")


def files(raw, control=False):
    require(len(raw) % BLOCK == 0)
    items = {}
    cursor = 0
    view = memoryview(raw)
    while cursor + BLOCK <= len(raw):
        header = raw[cursor:cursor + BLOCK]
        if header == bytes(BLOCK):
            break
        # Do not let tarfile consume PAX/long-name records between actual
        # headers or silently reinterpret sparse/GNU numeric extensions.
        kind = header[156:157]
        require(kind in (b"0", b"\0", b"5") and
                header[257:265] in (b"ustar\00000", b"ustar  \x00") and
                len(items) < (32 if control else MAX_FILES))
        for start, stop in ((100, 108), (108, 116), (116, 124), (124, 136), (136, 148)):
            require(re.fullmatch(rb"[0-7]+[\0 ]*", header[start:stop].lstrip(b" ")))
        directory = kind == b"5"
        raw_name = tar_text(header[:100])
        require(raw_name and not any(header[157:257]))
        if header[257:265] == b"ustar\00000":
            prefix = tar_text(header[345:500])
            require(not any(header[500:]))
            if prefix:
                raw_name = prefix + "/" + raw_name
        else:
            # Old simple GNU framing only: no atime/ctime, continuation,
            # sparse maps, or other repurposed USTAR prefix/tail fields.
            require(not any(header[345:]))
        name = path(raw_name, directory=directory)
        binary = tarfile.TarInfo.frombuf(header, "ascii", "strict")
        require(name == path(binary.name, directory=directory) and name not in items and not binary.linkname and
                0 <= binary.size <= (CONTROL_MAX if control else DATA_MAX) and
                0 <= binary.mode <= 0o777 and (not directory or binary.size == 0) and
                (not control or not name or (not directory and name in CONTROL_NAMES)))
        begin = cursor + BLOCK
        end = begin + binary.size
        cursor = end + ((-binary.size) % BLOCK)
        require(cursor <= len(raw) and not any(view[end:cursor]))
        record = {"path": name, "type": "directory" if directory else "file",
                  "mode": f"{binary.mode:04o}", "uid": binary.uid, "gid": binary.gid, "size": binary.size}
        body = view[begin:end]
        if not directory:
            record["sha256"] = sha(body)
        items[name] = (record, body)
    require(len(raw) - cursor >= 2 * BLOCK and not any(view[cursor:]))
    for name in items:
        parts = name.split("/")
        for i in range(1, len(parts)):
            parent = "/".join(parts[:i])
            require(parent not in items or items[parent][0]["type"] == "directory")
    return items


def trigger_facts(raw):
    out, seen = [], set()
    for original in bytes(raw).split(b"\n"):
        require(len(original) <= 512 and not any(byte < 32 and byte != 9 for byte in original))
        line = original.strip(b" \t")
        if not line or line.startswith(b"#"):
            continue
        args = line.decode("ascii").split()
        require(len(args) == 2 and args[0] in TRIGGER_ACTIONS)
        action, target = args
        if target.startswith("/"):
            require("/" + path(target[1:]) == target)
        else:
            require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9+._-]{0,127}", target))
        require((action, target) not in seen and len(out) < 128)
        seen.add((action, target))
        out.append({"action": action, "trigger": target})
    return out


def inspect(fd, *, expected_size, expected_sha256, expected_version):
    require(type(expected_size) is int and 0 < expected_size <= DEB_MAX and
            re.fullmatch(r"[0-9a-f]{64}", expected_sha256) and expected_sha256 != "0" * 64 and
            re.fullmatch(r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~-]{0,79}", expected_version) and
            len(expected_version) <= 80 and not expected_version.endswith("-"))
    whole = held_exact_bytes(fd, expected_size, expected_sha256)
    control, payload = ar_members(whole)
    # Reuse the earlier exact identity gate. The strict walkers below are
    # the additional evidence for named control files and full data extent.
    _verify_control(whole, SimpleNamespace(name=PACKAGE, version=expected_version, architecture=ARCH))
    c = files(xz(control, CONTROL_MAX, memory=_CONTROL_XZ_MEMORY), control=True)
    d = files(xz(payload, DATA_MAX))
    require("control" in c and any(record["type"] == "file" for record, _ in d.values()))
    declarations = trigger_facts(c["triggers"][1]) if "triggers" in c else []
    return {"schema": "garm-bridge-deb-declared-evidence/v1", "archive_sha256": expected_sha256,
            "archive_size": expected_size, "package": PACKAGE, "architecture": ARCH, "version": expected_version,
            "control": [c[k][0] for k in sorted(c) if k],
            "maintainer_scripts": [c[k][0] for k in sorted(SCRIPTS & c.keys())],
            "trigger_declarations": declarations,
            "payload": [dict(d[k][0], path="/" + k) for k in sorted(d) if k],
            "host_effects_resolved": False, "installation_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--size", required=True, type=int)
    parser.add_argument("--version", required=True)
    a = parser.parse_args()
    try:
        fd = os.open(a.archive, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            facts = inspect(fd, expected_size=a.size, expected_sha256=a.sha256, expected_version=a.version)
        finally:
            os.close(fd)
    except (OSError, ValueError, EOFError, lzma.LZMAError, tarfile.TarError):
        print("No archive evidence: exact reviewed bytes or supported layout unavailable.", file=sys.stderr)
        return 1
    print(json.dumps(facts, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

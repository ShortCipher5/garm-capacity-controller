"""Offline candidate projection. Authenticity and ELF closure are separate checks."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import tarfile
import tempfile

from assemble import NAME, need, check_os_links

BASE_SIZES = {289246720}
BASE_HASH = "12b164a09ff825409f83c7ccb67a6345f252bbca204061c21efda7d3692fc9ce"
TOOLS = frozenset("""bash sh dash git curl tar gzip unzip openssl
    cat chmod cp cut dirname env find grep head id ln ls mkdir mktemp mv rm
    sed sort tail tee test touch tr uname uniq wc xargs readlink realpath
    sha256sum sleep true false which diff cmp date printf pwd stat install
    basename awk gawk mawk expr file dd du df sync ps timeout yes nproc""".split())
ALIASES = frozenset(("bin", "sbin", "lib", "lib64"))
CONFIG = frozenset(("etc/passwd", "etc/group", "etc/nsswitch.conf",
                    "etc/ssl/certs/ca-certificates.crt", "etc/ssl/openssl.cnf",
                    "etc/mime.types", "usr/share/misc/magic.mgc"))
LIBDIR = "usr/lib/x86_64-linux-gnu/"
DATA = ("usr/lib/git-core/", "usr/share/git-core/templates/", "usr/lib/ssl/")


def selected_base(name):
    if name == "usr/lib/ssl/private" or name.startswith("usr/lib/ssl/private/"):
        return False
    if name == "usr/bin/which.debianutils":
        return True
    if name in ALIASES or name in CONFIG or name.startswith(DATA):
        return True
    if name.startswith(LIBDIR):
        tail = name[len(LIBDIR):]
        return ("/" not in tail and (".so" in tail or tail.startswith("ld-linux"))) or tail.startswith(("ossl-modules/", "engines-3/"))
    if name.startswith(("usr/bin/", "etc/alternatives/")):
        return name.rsplit("/", 1)[-1] in TOOLS
    return name.startswith("usr/lib64/") and "/ld-linux" in name


def clean(name, *, selected=True):
    if name.startswith("./"):
        name = name[2:]
    p = PurePosixPath(name)
    need(name == p.as_posix() and not p.is_absolute() and len(name) <= 240 and
         0 < len(p.parts) <= 32 and all(x not in (".", "..") and "\0" not in x and (not selected or NAME.fullmatch(x)) for x in p.parts),
         "unsafe base member")
    return name


def normalize(archive, destination, *, expected=BASE_HASH, expected_sizes=BASE_SIZES,
              selection=selected_base):
    destination = Path(destination)
    need(destination.parent.is_dir() and not destination.exists() and not destination.is_symlink(), "new destination required")
    with open(archive, "rb") as source:
        st = os.fstat(source.fileno())
        need(st.st_size in expected_sizes and hashlib.file_digest(source, "sha256").hexdigest() == expected,
             "base bytes do not match reviewed input pin")
        source.seek(0)
        with tarfile.open(fileobj=source, mode="r:") as tar:
            index = {}
            for i, entry in enumerate(tar, 1):
                need(i <= 12000, "oversized base member inventory")
                if entry.name.rstrip("/") in ("", "."):
                    continue
                name = clean(entry.name, selected=False)
                need(name not in index, "duplicate base member")
                index[name] = entry
            selection_names = {name for name, row in index.items() if not row.isdir() and selection(name)}
            rows, links, regular, dirs = {}, {}, {}, set()
            # Never follow links or materialize filesystem devices. A selected
            # hardlink gets an independent immutable copy of exact archive bytes.
            for name in sorted(selection_names):
                clean(name)
                entry = index[name]
                parts = name.split("/")
                ancestors = {"/".join(parts[:i]) for i in range(1, len(parts))}
                need(all(index[x].isdir() for x in ancestors if x in index), "non-directory source ancestor")
                dirs.update(ancestors)
                if entry.issym():
                    raw = entry.linkname
                    # Lexically canonicalize only normal relative paths or
                    # source-rooted absolute paths; reject canceled descent.
                    tail = raw.lstrip("/").split("/")
                    if raw.startswith("/"):
                        need(not raw.startswith("//"), "unsafe source absolute link")
                        resolved = clean(raw[1:])
                    else:
                        parents = parts[:-1]
                        while tail and tail[0] == "..":
                            need(parents, "source link escapes root")
                            parents.pop()
                            tail.pop(0)
                        resolved = clean("/".join(parents + tail))
                    first, separator, remainder = resolved.partition("/")
                    alias = index.get(first)
                    if (separator and first in ALIASES and alias is not None and alias.issym()
                            and alias.linkname == "usr/" + first):
                        resolved = "usr/" + first + "/" + remainder
                    normalized = posixpath.relpath(resolved, posixpath.dirname(name) or ".")
                    links[name] = normalized
                    rows[name] = {"target": normalized}
                    continue
                target = entry
                if entry.islnk():
                    other = clean(entry.linkname)
                    target = index.get(other)
                    need(target is not None and target.isfile() and target.uid == entry.uid and
                         target.gid == entry.gid and target.mode == entry.mode,
                         "unsafe base hardlink target")
                need(target.isfile() and not target.mode & 0o7022 and target.size <= 64 << 20,
                     "unsafe selected base file")
                need(target.uid == 0 and target.gid == 0, "selected base file is not root:root")
                regular[name] = target
            if links.get("sbin") == "usr/sbin":
                source_sbin = index.get("usr/sbin")
                need(source_sbin is not None and source_sbin.isdir() and
                     source_sbin.uid == 0 and source_sbin.gid == 0 and
                     not source_sbin.mode & 0o7022 and
                     index.get("usr") is not None and index["usr"].isdir(),
                     "missing or unsafe source usr/sbin directory")
                dirs.update(("usr", "usr/sbin"))
            check_os_links(links, set(regular), dirs, forbid_runner=True)
            need(len(selection_names) <= 2500 and sum(x.size for x in regular.values()) <= 320 << 20,
                 "trimmed Debian base exceeds v4 leaf/payload budget")
            with tempfile.TemporaryDirectory(prefix=".protected-debian-", dir=destination.parent) as tmp:
                root = Path(tmp) / "root"
                root.mkdir(mode=0o700)
                for name in sorted(dirs):
                    (root / name).mkdir(exist_ok=True)
                for name, row in regular.items():
                    with tar.extractfile(row) as reader, (root / name).open("xb") as out:
                        h, size = hashlib.sha256(), 0
                        for b in iter(lambda: reader.read(1 << 20), b""):
                            size += len(b)
                            need(size <= row.size, "archive file exceeds declared size")
                            h.update(b)
                            out.write(b)
                        need(size == row.size, "archive file truncated")
                    facts = {"sha256": h.hexdigest(), "size": size, "mode": "0555" if row.mode & 0o100 else "0444"}
                    (root / name).chmod(int(facts["mode"], 8))
                    rows[name] = facts
                for name, raw in links.items():
                    (root / name).symlink_to(raw)
                after = os.fstat(source.fileno())
                need((st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) ==
                     (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                     "base archive changed while projecting")
                destination.mkdir(mode=0o700)
                os.rename(root, destination / "root")
                (destination / "projected-files.json").write_text(json.dumps(rows, sort_keys=True, separators=(",", ":"))+"\n")
    return {"regular": len(regular), "links": len(links), "directories": len(dirs),
            "payload_bytes": sum(x.size for x in regular.values()), "qualified": False}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("destination", type=Path)
    args = p.parse_args()
    try:
        print(json.dumps(normalize(args.archive, args.destination), sort_keys=True))
    except (OSError, tarfile.TarError, ValueError) as e:
        p.exit(1, f"Debian projection refused: {e}\n")

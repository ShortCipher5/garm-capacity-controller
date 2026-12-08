"""Stage only the pinned protected runner inventory; never run it."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import stat
import tarfile
import tempfile

REQUIRED = {"bin/Runner.Listener", "bin/Runner.Listener.dll"}
MAX_ARCHIVE = 512 << 20
MAX_EXPANDED = 1536 << 20
PIN = re.compile(r"[0-9a-f]{64}")
COMPONENT = re.compile(r"[A-Za-z0-9_.+-]+")
SCOPED_SCHEMA = "protected-runner-stage-v3"
SCOPED_PREFIX = ("lib", "node_modules", "npm", "node_modules")
VENDOR_SCOPES = {
    "node20": frozenset(("@isaacs", "@npmcli", "@pkgjs", "@sigstore", "@tufjs")),
    "node24": frozenset(("@gar", "@isaacs", "@npmcli", "@sigstore", "@tufjs")),
}
SCOPE_INDEX = 2 + len(SCOPED_PREFIX)
VENDOR_LINKS = {
    f"externals/{node}/bin/{name}": target
    for node in ("node20", "node24")
    for name, target in (
        ("corepack", "../lib/node_modules/corepack/dist/corepack.js"),
        ("npm", "../lib/node_modules/npm/bin/npm-cli.js"),
        ("npx", "../lib/node_modules/npm/bin/npx-cli.js"),
    )
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def strict_json(data):
    def unique(items):
        obj = {}
        for key, value in items:
            need(key not in obj, "duplicate manifest key")
            obj[key] = value
        return obj
    return json.loads(data, object_pairs_hook=unique)


def digest_stream(source, maximum):
    total, digest = 0, hashlib.sha256()
    for chunk in iter(lambda: source.read(1 << 20), b""):
        total += len(chunk)
        need(total <= maximum, "archive exceeds compressed bound")
        digest.update(chunk)
    return digest.hexdigest()


def path_parts(name, *, scoped=False):
    need(type(name) is str and 0 < len(name) <= 240, "invalid archive path")
    parts = name.split("/")
    need(len(parts) <= 32, "unsafe archive path")
    if scoped and len(parts) > SCOPE_INDEX and parts[SCOPE_INDEX].startswith("@"):
        need(parts[0] == "externals" and tuple(parts[2:SCOPE_INDEX]) == SCOPED_PREFIX
             and parts[SCOPE_INDEX] in VENDOR_SCOPES.get(parts[1], ()), "unapproved npm scope")
        plain = parts[:SCOPE_INDEX] + parts[SCOPE_INDEX + 1:]
    else:
        plain = parts
    need(all(COMPONENT.fullmatch(p) and p not in (".", "..") for p in plain), "unsafe archive path")
    return parts


class Bounded:
    def __init__(self, wrapped):
        self.wrapped, self.remaining = wrapped, MAX_EXPANDED

    def read(self, n):
        need(0 <= n <= self.remaining, "archive exceeds expanded bound")
        data = self.wrapped.read(n)
        self.remaining -= len(data)
        return data


def parse_lock(raw, expected):
    need(type(expected) is str and PIN.fullmatch(expected) and hashlib.sha256(raw).hexdigest() == expected,
         "unapproved runner staging lock")
    lock = strict_json(raw)
    need(type(lock) is dict, "invalid staging lock")
    schema = lock.get("schema")
    fields = {"schema", "archive_sha256", "files"}
    if schema in ("protected-runner-stage-v2", SCOPED_SCHEMA):
        need(set(lock) == fields | {"links"} and type(lock["links"]) is dict
             and len(lock["links"]) <= len(VENDOR_LINKS)
             and (schema == SCOPED_SCHEMA or lock["links"]), "invalid staging link inventory")
    else:
        need(schema == "protected-runner-stage-v1" and set(lock) == fields, "invalid staging lock")
    need(type(lock["archive_sha256"]) is str and PIN.fullmatch(lock["archive_sha256"]), "invalid archive pin")
    files = lock["files"]
    links = lock.get("links", {})
    need(type(files) is dict and REQUIRED <= files.keys() and len(files) + len(links) <= 12000,
         "missing listener or oversized inventory")
    dirs = set()
    for name, facts in files.items():
        parts = path_parts(name, scoped=schema == SCOPED_SCHEMA)
        need("@" not in name or len(parts) > SCOPE_INDEX + 1, "scope directory cannot be a regular file")
        need(len(parts) > 1 and parts[0] in ("bin", "externals"), "path outside selected runner trees")
        need(type(facts) is dict and set(facts) == {"sha256", "size", "mode"} and
             type(facts["sha256"]) is str and PIN.fullmatch(facts["sha256"]) and
             type(facts["size"]) is int and 0 <= facts["size"] <= MAX_EXPANDED and
             facts["mode"] in ("0444", "0555"), "invalid file pin")
        dirs.update("/".join(parts[:i]) for i in range(1, len(parts)))
    # A reviewed v2 lock may select a subset of the six known vendor leaves;
    # the archive still refuses every selected link absent from that lock.
    for name, literal in links.items():
        need(name in VENDOR_LINKS and type(literal) is str and literal == VENDOR_LINKS[name],
             "unapproved vendor link")
        parts = path_parts(name)
        target = posixpath.normpath(posixpath.join(posixpath.dirname(name), literal))
        need(target in files and files[target]["mode"] == "0555" and files[target]["size"] > 0,
             "vendor link target lacks a regular executable pin")
        dirs.update("/".join(parts[:i]) for i in range(1, len(parts)))
    leaves = files.keys() | links.keys()
    need(not (files.keys() & links.keys()) and not (dirs & leaves)
         and sum(f["size"] for f in files.values()) <= MAX_EXPANDED,
         "overlapping or oversized runner inventory")
    need(files["bin/Runner.Listener"]["mode"] == "0555" and all(files[p]["size"] for p in REQUIRED),
         "invalid listener pins")
    return lock, dirs


def stage(archive_path, destination, lock_bytes, expected_lock):
    lock, dirs = parse_lock(lock_bytes, expected_lock)
    files, links = lock["files"], lock.get("links", {})
    scoped = lock["schema"] == SCOPED_SCHEMA
    need(not os.path.lexists(destination), "destination already exists")
    fd = os.open(archive_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as archive, tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        archive_stat = os.fstat(archive.fileno())
        need(stat.S_ISREG(archive_stat.st_mode) and archive_stat.st_size <= MAX_ARCHIVE, "unsafe archive input")
        need(digest_stream(archive, MAX_ARCHIVE) == lock["archive_sha256"], "archive SHA-256 mismatch")
        archive.seek(0)
        found, headers = set(), set()
        rooted, root_seen = None, False
        with gzip.GzipFile(fileobj=archive) as decompressed:
            bound = Bounded(decompressed)
            with tarfile.open(fileobj=bound, mode="r|", bufsize=tarfile.BLOCKSIZE, format=tarfile.USTAR_FORMAT) as tar:
                for entry in tar:
                    raw = entry.name
                    need(len(headers) + int(root_seen) < 20000 and not entry.pax_headers and not entry.sparse,
                         "extended, sparse or oversized archive")
                    # Upstream packs against layout directory ".".
                    if raw in (".", "./"):
                        need(rooted is None and entry.isdir() and entry.size == 0,
                             "invalid or repeated archive root")
                        rooted, root_seen = True, True
                        continue
                    if rooted is None:
                        rooted = False
                    prefixed = raw.startswith("./")
                    need(prefixed == rooted, "mixed or missing archive root prefix")
                    name = raw[2:] if prefixed else raw
                    parts = path_parts(name, scoped=scoped)
                    need(name not in headers, "duplicate archive path")
                    headers.add(name)
                    if parts[0] not in ("bin", "externals"):
                        # Normal upstream root scripts are deliberately ignored,
                        # not copied or executed; names and counts remain bounded.
                        if links or scoped:
                            need(entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE) or
                                 (entry.isdir() and entry.size == 0), "unexpected nonregular archive member")
                        continue
                    if entry.isdir():
                        need(name in dirs and entry.size == 0, "unexpected selected directory")
                        continue
                    if name in links:
                        need(entry.issym() and entry.size == 0 and entry.linkname == links[name],
                             "archive vendor link does not match its pin")
                        found.add(name)
                        continue
                    need(entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and name in files,
                         "unexpected or nonregular selected member")
                    facts = files[name]
                    need(entry.size == facts["size"] and not entry.mode & 0o7022
                         and bool(entry.mode & 0o100) == (facts["mode"] == "0555"), "archive member size/mode mismatch")
                    output = Path(temp) / name
                    output.parent.mkdir(parents=True, exist_ok=True)
                    reader = tar.extractfile(entry)
                    need(reader is not None, "unreadable selected member")
                    digest = hashlib.sha256()
                    with reader, output.open("xb") as out:
                        for chunk in iter(lambda: reader.read(1 << 20), b""):
                            digest.update(chunk)
                            out.write(chunk)
                    need(digest.hexdigest() == facts["sha256"], "selected member SHA-256 mismatch")
                    output.chmod(int(facts["mode"], 8))
                    found.add(name)
            # Align tarfile's stream reads to a single block. It stops on the
            # first zero block; require the USTAR second block and read through
            # the gzip trailer to reject appended nonzero payloads.
            need(bound.read(tarfile.BLOCKSIZE) == bytes(tarfile.BLOCKSIZE), "missing tar terminator")
            while True:
                trailing = bound.read(min(1 << 16, bound.remaining))
                if not trailing:
                    need(bound.remaining > 0, "archive exceeds expanded bound")
                    break
                need(not any(trailing), "unexpected data after tar terminator")
        need(found == (files.keys() | links.keys()), "missing selected package members")
        archive.seek(0)
        need(digest_stream(archive, MAX_ARCHIVE) == lock["archive_sha256"], "archive changed while staging")
        # Regular-file writes and verification are complete.
        # Never follow or extract links; publish the reviewed literals unchanged.
        for name, literal in sorted(links.items()):
            output = Path(temp) / name
            output.parent.mkdir(parents=True, exist_ok=True)
            output.symlink_to(literal)
        destination.mkdir(mode=0o700)
        # Names come from a reviewed manifest and destination is exclusive.
        for name in ("bin", "externals"):
            source = Path(temp) / name
            if source.exists():
                source.rename(destination / name)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for option in ("archive", "destination", "lock"):
        p.add_argument("--" + option, type=Path, required=True)
    p.add_argument("--expected-lock-sha256", required=True)
    args = p.parse_args()
    try:
        with args.lock.open("rb") as f:
            raw = f.read((4 << 20) + 1)
        need(len(raw) <= 4 << 20, "oversized staging lock")
        stage(args.archive, args.destination, raw, args.expected_lock_sha256)
    except (OSError, TypeError, ValueError, EOFError, tarfile.TarError) as exc:
        p.exit(1, f"Staging refused: {exc}\n")


if __name__ == "__main__":
    main()

"""Offline cross-check of reviewed Cargo.lock, registry records, and held vendor trees.

There is no fetch, extraction, build, signature verifier or CLI. The trusted
caller independently authenticates the crates.io index archive and pins its
exact raw per-crate bytes. It separately reviews the expected normalized vendor
trees against independently hashed official .crate archives. Neither Cargo.lock
nor .cargo-checksum.json, HTTP origin strings, or this return value supply that
provenance. A closed, immutable, trusted Linux staging filesystem and a separate
work deadline are prerequisites; reverify before consuming a reopened path.
"""

from dataclasses import dataclass
import hashlib
import hmac
import io
import json
import os
import re
import stat
import tomllib


ORIGIN = "registry+https://github.com/rust-lang/crates.io-index"
ROOT = "garm-sequoia-verifier-review"
CRATE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
SEMVER = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
HEX = re.compile(r"[0-9a-f]{64}")
_MAX_INDEX_BYTES = 16 << 20
_MAX_ROW_BYTES = 1 << 20
_MAX_LOCK_BYTES = 4 << 20
_MAX_CHECKSUM_BYTES = 16 << 20
_BLOCK = 256 << 10
_CHECKSUM_NAME = ".cargo-checksum.json"
_CHECKSUM_COMMENT = (
    "This file only protects against accidental modifications. "
    "It is not a security mechanism and does not protect against malicious changes."
)


@dataclass(frozen=True, slots=True)
class ReviewedRegistryIndex:
    name: str
    raw: bytes
    reviewed_sha256: str


@dataclass(frozen=True, slots=True)
class HeldVendorTree:
    name: str
    version: str
    directory_fd: int
    independently_reviewed_tree_sha256: str


@dataclass(frozen=True, slots=True)
class ObservedCargoSource:
    name: str
    version: str
    archive_sha256_from_registry: str
    measured_vendor_tree_sha256: str


def _need(value, message):
    if not value:
        raise ValueError(message)


def _sha(value):
    return type(value) is str and HEX.fullmatch(value) and value != "0" * 64


def _valid_name(value):
    return type(value) is str and CRATE_NAME.fullmatch(value)


def _valid_version(value):
    return type(value) is str and len(value) <= 96 and SEMVER.fullmatch(value)


def _unique_fields(pairs):
    row = {}
    for key, value in pairs:
        _need(key not in row, "duplicate JSON field")
        row[key] = value
    return row


def _bad_number(_value):
    raise ValueError("invalid JSON number")


def _json(data):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields, parse_constant=_bad_number)
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("invalid frozen registry or vendor JSON") from None


def _lock(raw, expected):
    _need(
        type(raw) is bytes and 0 < len(raw) <= _MAX_LOCK_BYTES and _sha(expected)
        and hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected),
        "reviewed Cargo.lock digest mismatch",
    )
    try:
        lock = tomllib.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ValueError("invalid frozen Cargo.lock") from None
    entries = lock.get("package")
    _need(
        set(lock) == {"version", "package"} and type(lock["version"]) is int and lock["version"] == 4
        and type(entries) is list and 2 <= len(entries) <= 1024,
        "expected reviewed v4 Cargo.lock package list",
    )
    roots = []
    registry = {}
    for row in entries:
        _need(type(row) is dict and not set(row) - {"name", "version", "source", "checksum", "dependencies"},
              "unexpected Cargo.lock package fields")
        name, version = row.get("name"), row.get("version")
        _need(_valid_name(name) and _valid_version(version), "malformed Cargo.lock package identity")
        if name == ROOT:
            roots.append(row)
            continue
        checksum = row.get("checksum")
        _need(
            row.get("source") == ORIGIN and _sha(checksum) and (name, version) not in registry,
            "unexpected, repeated, or unpinned Cargo.lock source",
        )
        registry[name, version] = checksum
    _need(
        roots == [{"name": ROOT, "version": "0.0.0", "dependencies": ["sequoia-openpgp"]}]
        and [key for key in registry if key[0] == "sequoia-openpgp"] == [("sequoia-openpgp", "2.5.1")],
        "wrong standalone verifier package identity",
    )
    return registry


def _registry(items, expected, total_max):
    _need(type(items) is tuple and len(items) == len(expected), "exact reviewed registry index set required")
    names = set()
    used = 0
    for item in items:
        _need(
            type(item) is ReviewedRegistryIndex and _valid_name(item.name) and item.name in expected
            and item.name not in names and type(item.raw) is bytes and 0 < len(item.raw) <= _MAX_INDEX_BYTES
            and _sha(item.reviewed_sha256),
            "unexpected reviewed registry index",
        )
        used += len(item.raw)
        _need(used <= total_max, "reviewed registry index budget exceeded")
        _need(hmac.compare_digest(hashlib.sha256(item.raw).hexdigest(), item.reviewed_sha256),
              "reviewed registry index digest mismatch")
        names.add(item.name)
        selected = expected[item.name]
        seen = set()
        with io.BytesIO(item.raw) as raw:
            while line := raw.readline(_MAX_ROW_BYTES + 1):
                _need(len(line) <= _MAX_ROW_BYTES and len(seen) < 16384, "reviewed registry row budget exceeded")
                row = _json(line)
                _need(type(row) is dict and row.get("name") == item.name
                      and _valid_version(row.get("vers")) and _sha(row.get("cksum"))
                      and type(row.get("yanked")) is bool, "invalid frozen registry row")
                version = row["vers"]
                _need(version not in seen, "ambiguous frozen registry package version")
                seen.add(version)
                if version in selected:
                    _need(not row["yanked"] and hmac.compare_digest(row["cksum"], selected[version]),
                          "locked package differs from the frozen crates.io index")
        _need(set(selected) <= seen, "locked package is absent from the frozen registry index")


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _leaf_name(name):
    _need(type(name) is str and name not in {"", ".", ".."} and
          not any(c in name for c in "/\\\0\r\n\t") and
          len(name.encode("utf-8", "strict")) <= 255, "unsupported vendor path")


def _charge(budget, index, amount):
    budget[index] -= amount
    _need(budget[index] >= 0, "reviewed vendor inventory budget exceeded")


def _walk(directory, prefix, device, budget, found, checksum_docs):
    start = os.fstat(directory)
    _need(stat.S_ISDIR(start.st_mode) and start.st_dev == device and not start.st_mode & 0o7000
          and len(prefix) <= 32, "unsupported vendor directory")
    seen = 0
    with os.scandir(directory) as entries:
        for entry in entries:
            seen += 1
            _charge(budget, 0, 1)
            name = entry.name
            _leaf_name(name)
            where = (*prefix, name)
            path = "/".join(where)
            _need(len(path.encode("utf-8")) <= 512, "vendor path exceeds reviewed extent")
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            is_dir = stat.S_ISDIR(info.st_mode)
            _need(info.st_dev == device and not info.st_mode & 0o7000
                  and (is_dir or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1)),
                  "unsupported vendor filesystem entry")
            descriptor = os.open(
                name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
                | (os.O_DIRECTORY if is_dir else 0), dir_fd=directory,
            )
            try:
                expected = _fingerprint(info)
                _need(_fingerprint(os.fstat(descriptor)) == expected, "vendor entry changed")
                if is_dir:
                    _walk(descriptor, where, device, budget, found, checksum_docs)
                else:
                    size = info.st_size
                    _need(size >= 0, "invalid vendor file size")
                    _charge(budget, 1, size)
                    checksum = not prefix and name == _CHECKSUM_NAME
                    _need(not checksum or 0 < size <= _MAX_CHECKSUM_BYTES, "vendor checksum size outside bounds")
                    raw = bytearray()
                    digest = hashlib.sha256()
                    offset = 0
                    while offset < size:
                        data = os.pread(descriptor, min(_BLOCK, size - offset), offset)
                        _need(bool(data), "vendor file ended early")
                        digest.update(data)
                        if checksum:
                            raw.extend(data)
                        offset += len(data)
                    _need(os.pread(descriptor, 1, offset) == b"", "vendor file exceeded observed extent")
                    if checksum:
                        _need(not info.st_mode & 0o111, "unexpected executable Cargo checksum")
                        checksum_docs.append(_json(raw))
                    else:
                        found.append((path, info.st_mode & 0o111, size, digest.hexdigest()))
                _need(_fingerprint(os.fstat(descriptor)) == expected, "vendor entry changed during read")
            finally:
                os.close(descriptor)
    _need(seen and _fingerprint(os.fstat(directory)) == _fingerprint(start), "empty or changed vendor directory")


def _vendor(directory_fd, archive_sha, expected_tree, budget):
    descriptor = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=directory_fd)
    try:
        first = os.fstat(descriptor)
        files, checksum = [], []
        _walk(descriptor, (), first.st_dev, budget, files, checksum)
        _need(files and len(checksum) == 1 and _fingerprint(os.fstat(descriptor)) == _fingerprint(first),
              "missing or changed vendor data")
    finally:
        os.close(descriptor)
    document = checksum[0]
    _need(type(document) is dict and (
              set(document) == {"package", "files"} or (
                  set(document) == {"$comment", "package", "files"}
                  and document["$comment"] == _CHECKSUM_COMMENT
              )
          )
          and _sha(document["package"]) and hmac.compare_digest(document["package"], archive_sha)
          and type(document["files"]) is dict and document["files"] == {r[0]: r[3] for r in files},
          "Cargo vendor checksum does not match registry and measured files")
    # Manifest v1: sorted [exact decoded relative path, executable bits,
    # size, sha256] arrays in canonical ASCII JSON. The independently pinned
    # source-derived inventory must use the same definition. The generated
    # .cargo-checksum.json is compared semantically and never used as authority.
    descriptor_bytes = json.dumps(sorted(files), ensure_ascii=True, separators=(",", ":")).encode("ascii")
    digest = hashlib.sha256(b"garm/cargo-vendor-tree/v1\0" + descriptor_bytes).hexdigest()
    _need(hmac.compare_digest(digest, expected_tree), "vendor tree differs from independent source pin")
    return digest


def observe_cargo_sources(
    raw_lock: bytes, *, reviewed_lock_sha256: str, indexes: tuple[ReviewedRegistryIndex, ...],
    vendor_trees: tuple[HeldVendorTree, ...], max_index_bytes: int, max_entries: int, max_file_bytes: int,
) -> tuple[ObservedCargoSource, ...]:
    """Observe exact locked inputs without certifying resolver closure or an installation."""
    _need(all(type(n) is int and 0 < n <= cap for n, cap in (
        (max_index_bytes, 192 << 20), (max_entries, 262144), (max_file_bytes, 4 << 30),
    )), "explicit reviewed inventory budgets required")
    locked = _lock(raw_lock, reviewed_lock_sha256)
    expected = {}
    for (name, version), checksum in locked.items():
        expected.setdefault(name, {})[version] = checksum
    _registry(indexes, expected, max_index_bytes)
    _need(type(vendor_trees) is tuple and len(vendor_trees) == len(locked), "exact reviewed vendor tree set required")
    trees = {}
    for tree in vendor_trees:
        _need(
            type(tree) is HeldVendorTree and _valid_name(tree.name) and _valid_version(tree.version)
            and (tree.name, tree.version) in locked and (tree.name, tree.version) not in trees
            and type(tree.directory_fd) is int and 3 <= tree.directory_fd <= (1 << 31) - 1
            and _sha(tree.independently_reviewed_tree_sha256), "unexpected reviewed vendor tree",
        )
        trees[tree.name, tree.version] = tree
    budget = [max_entries, max_file_bytes]
    roots = set()
    result = []
    try:
        for key in sorted(locked):
            tree = trees[key]
            info = os.fstat(tree.directory_fd)
            identity = (info.st_dev, info.st_ino)
            _need(stat.S_ISDIR(info.st_mode) and identity not in roots, "expected distinct held directories")
            roots.add(identity)
            digest = _vendor(tree.directory_fd, locked[key], tree.independently_reviewed_tree_sha256, budget)
            result.append(ObservedCargoSource(*key, locked[key], digest))
    except (OSError, UnicodeError):
        raise ValueError("could not observe held Cargo vendor files") from None
    return tuple(result)

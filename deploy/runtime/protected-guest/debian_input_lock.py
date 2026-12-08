"""Decode candidate Debian package pins; do not verify or execute them."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import re


SCHEMA = "protected-guest-debian-inputs-v1"
MAX_LOCK_BYTES = 256 * 1024
MAX_PACKAGES = 256
MAX_SIZE = (1 << 63) - 1
# No moving aliases (stable, oldstable) or caller-supplied archive hosts.
SUITES = (
    ("trixie", "debian", "pool/main/", False),
    ("trixie-updates", "debian", "pool/main/", True),
    ("trixie-security", "debian-security", "pool/updates/main/", True),
)
DISTRIBUTION = "debian"
ARCHITECTURE = "amd64"
INDEX_PATH = "main/binary-amd64/Packages.xz"
SHA256 = re.compile(r"[0-9a-f]{64}")
FINGERPRINT = re.compile(r"[0-9A-F]{40}")
NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{1,127}")
# A deliberately limited subset of Debian's version syntax. No URL delimiters.
VERSION = re.compile(r"(?:(?:0|[1-9][0-9]*):)?[0-9][A-Za-z0-9.+~-]*")
UTC_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


@dataclass(frozen=True, slots=True)
class BytePin:
    sha256: str
    size: int


@dataclass(frozen=True, slots=True)
class SuitePin:
    name: str
    archive: str
    release_date: datetime
    valid_until: datetime | None
    inrelease: BytePin
    keyring: BytePin
    required_signer_fingerprints: tuple[str, ...]
    index_path: str
    packages_index: BytePin


@dataclass(frozen=True, slots=True)
class PackagePin:
    name: str
    version: str
    architecture: str
    source_name: str
    source_version: str
    suite: str
    filename: str
    payload: BytePin


@dataclass(frozen=True, slots=True)
class DebianInputLock:
    schema: str
    distribution: str
    architecture: str
    snapshot: datetime
    suites: tuple[SuitePin, ...]
    packages: tuple[PackagePin, ...]


@dataclass(frozen=True, slots=True)
class DeclaredTiming:
    """Consistency with candidate timestamps and explicit review age, not trust."""

    snapshot_in_future: bool
    snapshot_too_old: bool
    expired_suites: tuple[str, ...]

    @property
    def within_declared_window(self) -> bool:
        return not (self.snapshot_in_future or self.snapshot_too_old or self.expired_suites)


def _need(ok, label):
    if not ok:
        raise ValueError(label)


def _fields(value, expected, label):
    _need(isinstance(value, dict) and set(value) == set(expected.split()), label)
    return value


def _unique_fields(pairs):
    obj = {}
    for key, value in pairs:
        _need(key not in obj, "duplicate Debian input lock field")
        obj[key] = value
    return obj


def _integer(value):
    _need(len(value.lstrip("-")) <= 19, "oversized integer in Debian input lock")
    return int(value)


def _noninteger(_):
    raise ValueError("non-integer number in Debian input lock")


def _is_matching(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _byte_pin(value, label):
    row = _fields(value, "sha256 size", label)
    digest, size = row["sha256"], row["size"]
    _need(_is_matching(digest, SHA256) and digest != "0" * 64, label)
    _need(type(size) is int and 0 < size <= MAX_SIZE, label)
    return BytePin(digest, size)


def _timestamp(value, label):
    _need(_is_matching(value, UTC_TIMESTAMP), label)
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError(label) from exc


def _suite(value, definition, snapshot):
    name, archive, _, requires_expiry = definition
    row = _fields(
        value,
        "name archive release_date valid_until inrelease keyring required_signer_fingerprints packages_index",
        "unexpected suite fields",
    )
    _need(row["name"] == name and row["archive"] == archive, "out-of-order or unsupported suite/archive")
    release = _timestamp(row["release_date"], "invalid declared release date")
    _need(release <= snapshot, "declared release date after snapshot")
    expiry = row["valid_until"]
    if expiry is None:
        _need(not requires_expiry, "missing declared expiry for updates/security suite")
    else:
        expiry = _timestamp(expiry, "invalid declared expiry")
        _need(snapshot < expiry, "declared suite expired at snapshot")
    signers = row["required_signer_fingerprints"]
    _need(
        isinstance(signers, list)
        and 0 < len(signers) <= 8
        and all(_is_matching(x, FINGERPRINT) and x != "0" * 40 for x in signers)
        and signers == sorted(set(signers)),
        "invalid, duplicated or unsorted required signer fingerprint",
    )
    index = _fields(row["packages_index"], "path sha256 size", "unexpected Packages index fields")
    _need(index["path"] == INDEX_PATH, "unsupported Packages index path")
    return SuitePin(
        name, archive, release, expiry, _byte_pin(row["inrelease"], "invalid InRelease byte pin"),
        _byte_pin(row["keyring"], "invalid archive keyring byte pin"), tuple(signers),
        INDEX_PATH, _byte_pin({"sha256": index["sha256"], "size": index["size"]}, "invalid Packages index byte pin"),
    )


def _version(value):
    return _is_matching(value, VERSION) and len(value) <= 128 and not value.endswith("-")


def _package(value, pools):
    row = _fields(
        value, "name version architecture source_name source_version suite filename sha256 size",
        "unexpected package fields",
    )
    name, version, arch = row["name"], row["version"], row["architecture"]
    source_name, source_version = row["source_name"], row["source_version"]
    suite, filename = row["suite"], row["filename"]
    _need(_is_matching(name, NAME) and _is_matching(source_name, NAME), "invalid package or source name")
    _need(_version(version) and _version(source_version), "invalid package or source version")
    _need(arch in (ARCHITECTURE, "all"), "unsupported package architecture")
    _need(isinstance(suite, str) and suite in pools, "missing package source suite")
    prefix = source_name[:4] if source_name.startswith("lib") else source_name[0]
    # Debian archive filenames use the version without its optional dpkg epoch.
    expected = f"{pools[suite]}{prefix}/{source_name}/{name}_{version.split(':', 1)[-1]}_{arch}.deb"
    _need(filename == expected, "package filename does not match exact suite and binary source")
    payload = _byte_pin({"sha256": row["sha256"], "size": row["size"]}, "invalid package payload byte pin")
    return PackagePin(name, version, arch, source_name, source_version, suite, filename, payload)


def decode_lock(raw: bytes) -> DebianInputLock:
    """Decode untrusted bytes only; never read files, signatures or ambient time."""
    _need(type(raw) is bytes and 0 < len(raw) <= MAX_LOCK_BYTES, "missing or oversized Debian input lock")
    try:
        decoded = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_fields,
            parse_int=_integer, parse_constant=_noninteger, parse_float=_noninteger,
        )
    except (UnicodeError, RecursionError, json.JSONDecodeError) as exc:
        raise ValueError("malformed Debian input lock JSON") from exc
    lock = _fields(decoded, "schema distribution architecture snapshot suites packages", "unexpected lock fields")
    _need(lock["schema"] == SCHEMA and lock["distribution"] == DISTRIBUTION, "unsupported Debian input lock schema")
    _need(lock["architecture"] == ARCHITECTURE, "unsupported lock architecture")
    snapshot = _timestamp(lock["snapshot"], "invalid Debian snapshot timestamp")
    _need(isinstance(lock["suites"], list) and len(lock["suites"]) == len(SUITES), "missing or extra source suites")
    suites = tuple(_suite(row, definition, snapshot) for row, definition in zip(lock["suites"], SUITES, strict=True))
    packages = lock["packages"]
    _need(isinstance(packages, list) and 0 < len(packages) <= MAX_PACKAGES, "missing or too many locked packages")
    pools = {name: prefix for name, _, prefix, _ in SUITES}
    packages = tuple(_package(row, pools) for row in packages)
    names = [row.name for row in packages]
    _need(names == sorted(set(names)), "duplicated or unsorted locked packages")
    return DebianInputLock(SCHEMA, DISTRIBUTION, ARCHITECTURE, snapshot, suites, packages)


def assess_declared_timing(
    lock: DebianInputLock, *, as_of: datetime, max_snapshot_age: timedelta
) -> DeclaredTiming:
    """Evaluate candidate timestamps only; there is no release-eligibility result."""
    _need(isinstance(as_of, datetime) and as_of.utcoffset() == timedelta(0), "explicit UTC review time required")
    _need(isinstance(max_snapshot_age, timedelta) and max_snapshot_age > timedelta(0), "positive review age limit required")
    return DeclaredTiming(
        as_of < lock.snapshot,
        as_of - lock.snapshot > max_snapshot_age,
        tuple(s.name for s in lock.suites if s.valid_until is not None and as_of >= s.valid_until),
    )

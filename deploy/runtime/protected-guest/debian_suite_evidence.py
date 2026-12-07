"""Offline Debian evidence construction after an independent signature verifier."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import io
import lzma
import re
from typing import Protocol

from debian_index_compare import MAX_INDEX_ROWS, AuthenticatedSuiteIndex, PackagesRow
from debian_input_lock import (
    ARCHITECTURE, FINGERPRINT, MAX_LOCK_BYTES, MAX_SIZE, SHA256, BytePin, SuitePin,
    DebianInputLock, assess_declared_timing, decode_lock,
)


MAX_INRELEASE = 2 * 1024 * 1024
MAX_KEYRING = 2 * 1024 * 1024
MAX_COMPRESSED = 32 * 1024 * 1024
MAX_PACKAGES = 128 * 1024 * 1024
MAX_XZ_MEMORY = 64 * 1024 * 1024
MAX_LINE = 64 * 1024
# Debian can emit large Provides lists in authenticated Packages indexes.
MAX_PACKAGES_PROVIDES_LINE = 128 * 1024
MAX_FIELDS = 128

FIELD = re.compile(rb"[!-9;-~]{1,128}")
COUNT = re.compile(rb"[0-9]{1,19}")
DIGEST = re.compile(rb"[0-9a-f]{64}")
INDEX_FILENAME = re.compile(rb"[A-Za-z0-9+._/-]{1,512}")
RELEASE_DATE = re.compile(
    rb"(Mon|Tue|Wed|Thu|Fri|Sat|Sun), ([0-9]{1,2}) "
    rb"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
    rb"([0-9]{4}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) (?:UTC|GMT|\+0000)"
)
MONTHS = b"Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
WEEKDAYS = b"Mon Tue Wed Thu Fri Sat Sun".split()


@dataclass(frozen=True, slots=True)
class ReviewedSuite:
    """Independent approval data, not populated from the lock being checked."""

    codename: str
    archive: str
    snapshot: datetime
    effective_snapshot_identity: str
    keyring: BytePin
    allowed_primary_signers: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class CooledSuite:
    """Exact offline bytes with effective provenance from the trusted collector."""

    codename: str
    effective_snapshot_identity: str
    inrelease: bytes
    keyring: bytes
    packages_xz: bytes


@dataclass(frozen=True, slots=True)
class SignatureWindow:
    reference_time: datetime
    not_before: datetime
    not_after: datetime


@dataclass(frozen=True, slots=True)
class VerifiedCleartext:
    """May only be built by the trusted verifier after actual verification."""

    release_text: bytes
    verified_primary_fingerprints: tuple[str, ...]


class SignatureVerifier(Protocol):
    def __call__(self, inrelease: bytes, keyring: bytes, window: SignatureWindow, /) -> VerifiedCleartext: ...


@dataclass(frozen=True, slots=True)
class _PreparedSuiteSignatureInput:
    """Pinned candidate bytes and window, not an authenticated signature result."""

    suite: SuitePin
    source: CooledSuite
    window: SignatureWindow
    allowed_primary_signers: tuple[str, ...]
    inrelease_pin: BytePin
    keyring_pin: BytePin
    index_pin: BytePin


def _need(ok, reason):
    if not ok:
        raise ValueError(reason)


def _measure(raw, limit, what):
    _need(type(raw) is bytes and 0 < len(raw) <= limit, f"invalid or oversized {what} bytes")
    return BytePin(hashlib.sha256(raw).hexdigest(), len(raw))


def _compare(raw, pin, limit, what):
    measured = _measure(raw, limit, what)
    _need(
        type(pin) is BytePin and type(pin.sha256) is str and SHA256.fullmatch(pin.sha256)
        and type(pin.size) is int
        and measured.size == pin.size and hmac.compare_digest(measured.sha256, pin.sha256),
        f"{what} byte pin mismatch",
    )
    return measured


def _stanzas(payload, fields, folded=frozenset(), *, allow_long_provides=False):
    """Strict bounded Deb822 reader; never collapses duplicate field names."""
    src = io.BytesIO(payload)
    read_limit = MAX_PACKAGES_PROVIDES_LINE if allow_long_provides else MAX_LINE
    while True:
        seen = set()
        captured = {}
        active = None
        while True:
            raw = src.readline(read_limit + 1)
            if not raw:
                if seen:
                    yield captured
                return
            _need(len(raw) <= read_limit and raw.endswith(b"\n"), "oversized or unterminated Debian metadata line")
            if len(raw) > MAX_LINE:
                _need(raw[:9].lower() == b"provides:", "oversized or unterminated Debian metadata line")
            line = raw[:-1].removesuffix(b"\r")
            _need(b"\r" not in line and b"\x00" not in line, "invalid Debian metadata control byte")
            if not line:
                break
            if line.startswith((b" ", b"\t")):
                _need(active is not None, "orphan Debian metadata continuation")
                if active in fields:
                    _need(active in folded, "folded simple Debian metadata field")
                    captured[active].append(line.strip(b" \t"))
                continue
            name, colon, value = line.partition(b":")
            _need(
                colon and FIELD.fullmatch(name) and not name.startswith((b"#", b"-")),
                "malformed Debian metadata field",
            )
            active = name.lower()
            _need(active not in seen and len(seen) < MAX_FIELDS, "duplicate or too many Debian metadata fields")
            seen.add(active)
            if active in fields:
                value = value.strip(b" \t")
                if active in folded:
                    _need(not value, "invalid Debian metadata multiline header")
                    captured[active] = []
                else:
                    _need(bool(value), "empty Debian metadata field")
                    captured[active] = value
        if seen:
            yield captured


def _date(value):
    parsed = RELEASE_DATE.fullmatch(value)
    _need(parsed, "invalid signed Debian Release timestamp")
    weekday, day, month, year, hour, minute, second = parsed.groups()
    result = datetime(int(year), MONTHS.index(month) + 1, int(day), int(hour), int(minute), int(second), tzinfo=timezone.utc)
    _need(WEEKDAYS[result.weekday()] == weekday, "invalid signed Debian Release weekday")
    return result


def _byte_pin(digest, size):
    _need(DIGEST.fullmatch(digest) and COUNT.fullmatch(size), "invalid Debian metadata byte pin")
    count = int(size)
    _need(digest != b"0" * 64 and 0 < count <= MAX_SIZE, "invalid Debian metadata byte pin")
    return BytePin(digest.decode("ascii"), count)


def _release(text, suite, now, *, decoded=False):
    _need(type(text) is bytes and 0 < len(text) <= MAX_INRELEASE, "invalid authenticated Release payload bounds")
    fields = {b"origin", b"codename", b"date", b"valid-until", b"architectures", b"components", b"sha256"}
    result = _stanzas(text, fields, {b"sha256"})
    row = next(result, None)
    _need(row and next(result, None) is None, "ambiguous or absent authenticated Release stanza")
    _need(fields - {b"valid-until"} <= set(row), "missing authenticated Release field")
    component = b"updates/main" if suite.archive == "debian-security" else b"main"
    codename = suite.name.encode("ascii")
    _need(
        row[b"origin"] == b"Debian" and row[b"codename"] == codename
        and ARCHITECTURE.encode("ascii") in row[b"architectures"].split()
        and component in row[b"components"].split(),
        "wrong authenticated Release origin, codename, architecture or component",
    )
    date = _date(row[b"date"])
    expiry = _date(row[b"valid-until"]) if b"valid-until" in row else None
    _need(date == suite.release_date and expiry == suite.valid_until, "signed Release date or expiry drift")
    _need(date <= now and (expiry is None or now < expiry), "signed Release outside review validity")
    wanted = suite.index_path.encode("ascii")
    found = None
    uncompressed = None
    if decoded:
        _need(wanted.endswith(b"/Packages.xz"), "expected reviewed Packages.xz path")
        uncompressed_path = wanted.removesuffix(b".xz")
    for entry in row[b"sha256"]:
        parts = entry.split()
        _need(len(parts) == 3, "malformed authenticated Release SHA256 entry")
        digest, size, path = parts
        _need(
            INDEX_FILENAME.fullmatch(path) and not ({b"", b".", b".."} & set(path.split(b"/"))),
            "invalid authenticated Release SHA256 path",
        )
        if path == wanted:
            _need(found is None, "duplicate signed Packages index declaration")
            found = _byte_pin(digest, size)
        if decoded and path == uncompressed_path:
            _need(uncompressed is None, "duplicate signed uncompressed Packages declaration")
            uncompressed = _byte_pin(digest, size)
    _need(found == suite.packages_index, "signed Packages index absent or mismatched")
    if decoded:
        _need(uncompressed is not None, "signed uncompressed Packages index absent")
        return date, expiry, uncompressed
    return date, expiry, found


def _packages(xz):
    decompressor = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=MAX_XZ_MEMORY)
    try:
        data = decompressor.decompress(xz, max_length=MAX_PACKAGES + 1)
    except lzma.LZMAError as exc:
        raise ValueError("invalid or excessive authenticated XZ Packages stream") from exc
    _need(
        len(data) <= MAX_PACKAGES and decompressor.eof and not decompressor.unused_data,
        "truncated, concatenated or oversized authenticated XZ Packages stream",
    )
    return _parse_packages(data)


def _parse_packages(data):
    required = {b"package", b"version", b"architecture", b"filename", b"size", b"sha256"}
    result = []
    for row in _stanzas(data, required | {b"source"}, allow_long_provides=True):
        _need(required <= set(row) and len(result) < MAX_INDEX_ROWS, "missing or too many Packages stanza records")
        selected = [row[k] for k in (b"package", b"version", b"architecture", b"filename")]
        _need(all(len(field) <= 512 for field in selected), "oversized Packages stanza value")
        source = row.get(b"source")
        _need(source is None or len(source) <= 260, "oversized Packages Source value")
        name, version, arch, filename = (field.decode("ascii") for field in selected)
        result.append(PackagesRow(name, version, arch, source.decode("ascii") if source else None,
                                  filename, _byte_pin(row[b"sha256"], row[b"size"])))
    return tuple(result)


def match_held_uncompressed_packages(proof, suite, *, reference_time, data):
    """Match already-held immutable decoded bytes to an authenticated member.

    Before constructing proof, a trusted in-process caller must compare the
    raw InRelease bytes with the independently reviewed suite pin, verify the
    signature for those same bytes and admit its signer and verification time
    under that policy. The suite must come from independently reviewed policy. This
    matcher does not verify signatures, decode a local cache format, authorize
    an archive, or emit the compressed evidence returned by build_suite_evidence.
    """
    _need(type(suite) is SuitePin and type(proof) is VerifiedCleartext and _signers(proof.verified_primary_fingerprints)
          and set(suite.required_signer_fingerprints) <= set(proof.verified_primary_fingerprints),
          "independent signature proof with required signers needed")
    _need(type(reference_time) is datetime and reference_time.utcoffset() == timedelta(0)
          and reference_time.microsecond == 0, "explicit UTC reference time at whole seconds required")
    _, _, pin = _release(proof.release_text, suite, reference_time, decoded=True)
    _compare(data, pin, MAX_PACKAGES, "uncompressed Packages")
    return _parse_packages(data)


def _signers(value):
    return (
        type(value) is tuple and 0 < len(value) <= 16
        and all(type(s) is str and FINGERPRINT.fullmatch(s) and s != "0" * 40 for s in value)
        and len(set(value)) == len(value)
    )


def _suite_map(items, kind, expected):
    _need(type(items) is tuple and len(items) == len(expected), "exact reviewed and cooled Debian suites required")
    result = {}
    for item in items:
        _need(
            type(item) is kind and type(item.codename) is str and item.codename in expected
            and item.codename not in result,
            "invalid or duplicate input suite",
        )
        result[item.codename] = item
    return result


def _prepare_suite_signature_inputs(
    lock_bytes: bytes, *, expected_lock_sha256: str, reviewed: tuple[ReviewedSuite, ...],
    inputs: tuple[CooledSuite, ...], reference_time: datetime, max_snapshot_age: timedelta,
) -> tuple[DebianInputLock, tuple[_PreparedSuiteSignatureInput, ...]]:
    """Validate the whole reviewed candidate bundle before any signature adapter call."""
    _need(
        type(expected_lock_sha256) is str and SHA256.fullmatch(expected_lock_sha256)
        and expected_lock_sha256 != "0" * 64
        and hmac.compare_digest(
            _measure(lock_bytes, MAX_LOCK_BYTES, "reviewed lock").sha256, expected_lock_sha256,
        ),
        "independently reviewed lock digest mismatch",
    )
    lock = decode_lock(lock_bytes)
    _need(
        type(reference_time) is datetime and reference_time.utcoffset() == timedelta(0)
        and reference_time.microsecond == 0,
        "explicit UTC reference time at whole seconds required",
    )
    timing = assess_declared_timing(lock, as_of=reference_time, max_snapshot_age=max_snapshot_age)
    _need(timing.within_declared_window, "declared snapshot age or suite expiry outside review policy")
    names = {suite.name for suite in lock.suites}
    approved = _suite_map(reviewed, ReviewedSuite, names)
    supplied = _suite_map(inputs, CooledSuite, names)
    prepared = []
    for suite in lock.suites:
        authority, src = approved[suite.name], supplied[suite.name]
        _need(
            authority.archive == suite.archive and authority.snapshot == lock.snapshot
            and type(authority.effective_snapshot_identity) is str
            and re.fullmatch(r"[!-~]{1,512}", authority.effective_snapshot_identity)
            and type(src.effective_snapshot_identity) is str
            and authority.effective_snapshot_identity == src.effective_snapshot_identity,
            "independently reviewed archive or effective snapshot identity mismatch",
        )
        _need(
            _signers(authority.allowed_primary_signers)
            and set(suite.required_signer_fingerprints).issubset(authority.allowed_primary_signers),
            "lock requests a signer outside independent suite authority",
        )
        ring = _compare(src.keyring, authority.keyring, MAX_KEYRING, "approved keyring")
        _need(ring == suite.keyring, "reviewed keyring and lock disagree")
        signed = _compare(src.inrelease, suite.inrelease, MAX_INRELEASE, "InRelease")
        measured_index = _compare(src.packages_xz, suite.packages_index, MAX_COMPRESSED, "compressed Packages")
        prepared.append(_PreparedSuiteSignatureInput(
            suite, src, SignatureWindow(reference_time, suite.release_date, lock.snapshot),
            authority.allowed_primary_signers, signed, ring, measured_index,
        ))
    return lock, tuple(prepared)


def build_suite_evidence(
    lock_bytes: bytes, *, expected_lock_sha256: str, reviewed: tuple[ReviewedSuite, ...],
    inputs: tuple[CooledSuite, ...], reference_time: datetime, max_snapshot_age: timedelta,
    verifier: SignatureVerifier,
) -> tuple[AuthenticatedSuiteIndex, ...]:
    """Bind exact offline bytes to the verifier and produce complete typed index rows.

    Both review policy and the verifier are trusted in-process dependencies.
    There is no default verifier, ambient trust/keyring, or eligibility decision.
    """
    _need(callable(verifier), "independent signature verifier required")
    lock, prepared = _prepare_suite_signature_inputs(
        lock_bytes, expected_lock_sha256=expected_lock_sha256, reviewed=reviewed, inputs=inputs,
        reference_time=reference_time, max_snapshot_age=max_snapshot_age,
    )
    output = []
    for item in prepared:
        src, suite = item.source, item.suite
        proof = verifier(src.inrelease, src.keyring, item.window)
        _need(type(proof) is VerifiedCleartext, "signature verifier did not return authenticated cleartext")
        signers = proof.verified_primary_fingerprints
        _need(
            _signers(signers)
            and set(suite.required_signer_fingerprints) <= set(signers) <= set(item.allowed_primary_signers),
            "missing required or unexpected independently verified signer",
        )
        date, expiry, signed_index = _release(proof.release_text, suite, reference_time)
        output.append(AuthenticatedSuiteIndex(
            suite.archive, lock.snapshot, suite.name, date, expiry, item.inrelease_pin, item.keyring_pin,
            tuple(sorted(signers)), suite.index_path, signed_index, item.index_pin, _packages(src.packages_xz),
        ))
    return tuple(output)

"""Compare reviewed Debian pins with verifier-supplied authenticated index evidence.

This is an internal trust boundary, not an authentication implementation.
Never build AuthenticatedSuiteIndex from a user document or from a lock alone.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
import re

from debian_input_lock import ARCHITECTURE, FINGERPRINT, BytePin, DebianInputLock, PackagePin, SuitePin


MAX_INDEX_ROWS = 200_000
SOURCE = re.compile(r"([a-z0-9][a-z0-9+.-]{1,127})(?:[ \t]+\(([0-9A-Za-z.+:~-]{1,128})\))?")


@dataclass(frozen=True, slots=True)
class PackagesRow:
    """A single stanza from a bounded, unambiguous Packages parser."""

    name: str
    version: str
    architecture: str
    source: str | None
    filename: str
    payload: BytePin


@dataclass(frozen=True, slots=True)
class AuthenticatedSuiteIndex:
    """Evidence that only the independent in-process verifier may construct.

    Archive and snapshot identify the verified source selection. Codename,
    dates and signed index path/pin come from the authenticated Release text.
    Report only independently authorized, successfully verified primary
    signers. Index rows must come from parsing the same measured compressed
    index, not from a caller-selected, second input or a filtered subset.
    """

    archive: str
    snapshot: datetime
    codename: str
    release_date: datetime
    valid_until: datetime | None
    inrelease: BytePin
    keyring: BytePin
    verified_signer_fingerprints: tuple[str, ...]
    index_path: str
    signed_index: BytePin
    compressed_index: BytePin
    rows: tuple[PackagesRow, ...]


@dataclass(frozen=True, slots=True)
class MatchedPackageInput:
    """A matched stanza's payload pin and origin, not verified package bytes."""

    snapshot: datetime
    archive: str
    index_path: str
    index: BytePin
    package: PackagePin


def _need(ok, reason):
    if not ok:
        raise ValueError(reason)


def _pin_matches(measured, expected):
    return (
        type(measured) is BytePin
        and type(measured.size) is int
        and type(measured.sha256) is str
        and measured == expected
    )


def _time_matches(measured, expected):
    if expected is None:
        return measured is None
    return type(measured) is datetime and measured.utcoffset() == timedelta(0) and measured == expected


def _suite_matches(snapshot: datetime, suite: SuitePin, evidence: AuthenticatedSuiteIndex):
    _need(
        evidence.archive == suite.archive and evidence.codename == suite.name
        and _time_matches(evidence.snapshot, snapshot),
        f"authenticated archive/snapshot/codename mismatch: {suite.name}",
    )
    _need(
        _time_matches(evidence.release_date, suite.release_date)
        and _time_matches(evidence.valid_until, suite.valid_until),
        f"authenticated Release dates mismatch: {suite.name}",
    )
    _need(_pin_matches(evidence.inrelease, suite.inrelease), f"authenticated InRelease pin mismatch: {suite.name}")
    _need(_pin_matches(evidence.keyring, suite.keyring), f"independent keyring pin mismatch: {suite.name}")
    signers = evidence.verified_signer_fingerprints
    _need(
        type(signers) is tuple and 0 < len(signers) <= 16
        and all(type(x) is str and FINGERPRINT.fullmatch(x) and x != "0" * 40 for x in signers)
        and len(set(signers)) == len(signers)
        and set(suite.required_signer_fingerprints).issubset(signers),
        f"missing or malformed independently verified signers: {suite.name}",
    )
    _need(
        evidence.index_path == suite.index_path and _pin_matches(evidence.signed_index, suite.packages_index),
        f"authenticated Packages declaration mismatch: {suite.name}",
    )
    _need(
        _pin_matches(evidence.compressed_index, evidence.signed_index),
        f"measured compressed Packages pin mismatch: {suite.name}",
    )
    _need(type(evidence.rows) is tuple and len(evidence.rows) <= MAX_INDEX_ROWS, f"invalid Packages rows: {suite.name}")


def _identity(row):
    return row.name, row.version, row.architecture


def _match_row(expected: PackagePin, row: PackagesRow):
    if row.source is None:
        observed_source = (row.name, row.version)
    else:
        _need(type(row.source) is str and len(row.source) <= 260, f"invalid Packages Source: {expected.name}")
        parsed = SOURCE.fullmatch(row.source)
        _need(parsed is not None, f"invalid Packages Source: {expected.name}")
        observed_source = (parsed.group(1), parsed.group(2) or row.version)
    _need(
        observed_source == (expected.source_name, expected.source_version),
        f"authenticated Packages Source mismatch: {expected.name}",
    )
    _need(row.filename == expected.filename, f"authenticated Packages Filename mismatch: {expected.name}")
    _need(_pin_matches(row.payload, expected.payload), f"authenticated Packages payload pin mismatch: {expected.name}")


def match_package_inputs(
    lock: DebianInputLock, evidence: tuple[AuthenticatedSuiteIndex, ...]
) -> tuple[MatchedPackageInput, ...]:
    """Match every locked package exactly, or raise without returning a partial selection.

    This does not accept raw InRelease, Packages or user-supplied attestations.
    The caller must separately verify the original lock bytes and carry forward
    actual signature/anchor evidence. This function knows no clock and makes no
    authenticity, dependency-closure, payload-byte or eligibility decision.
    """
    _need(type(lock) is DebianInputLock, "decoded Debian input lock required")
    _need(type(evidence) is tuple and len(evidence) == len(lock.suites), "exact authenticated suite evidence required")
    by_codename = {}
    for item in evidence:
        _need(type(item) is AuthenticatedSuiteIndex and type(item.codename) is str, "invalid authenticated suite evidence")
        _need(item.codename not in by_codename, "duplicate authenticated suite evidence")
        by_codename[item.codename] = item

    targets = {suite.name: {} for suite in lock.suites}
    for package in lock.packages:
        _need(package.suite in targets, "locked package has no declared suite")
        identity = _identity(package)
        _need(identity not in targets[package.suite], "duplicate locked package identity")
        targets[package.suite][identity] = package

    matched = {}
    for suite in lock.suites:
        _need(suite.name in by_codename, f"missing authenticated suite evidence: {suite.name}")
        item = by_codename[suite.name]
        _suite_matches(lock.snapshot, suite, item)
        found = {}
        for row in item.rows:
            _need(type(row) is PackagesRow, f"invalid Packages stanza: {suite.name}")
            identity = _identity(row)
            _need(
                all(type(x) is str and 0 < len(x) <= 128 for x in identity)
                and row.architecture in (ARCHITECTURE, "all"),
                f"invalid Packages stanza identity: {suite.name}",
            )
            if identity not in targets[suite.name]:
                continue
            _need(identity not in found, f"ambiguous authenticated Packages stanza: {suite.name}/{row.name}")
            found[identity] = row
        for identity, expected in targets[suite.name].items():
            _need(identity in found, f"missing authenticated Packages stanza: {suite.name}/{expected.name}")
            _match_row(expected, found[identity])
            matched[suite.name, identity] = MatchedPackageInput(
                item.snapshot, item.archive, item.index_path, item.compressed_index, expected,
            )
    return tuple(matched[package.suite, _identity(package)] for package in lock.packages)

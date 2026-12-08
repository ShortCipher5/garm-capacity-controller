"""Select the exact reviewed dnsmasq-base input from authenticated Debian evidence.

This composes the existing offline suite-evidence producer and comparator into
the single reviewed Incus bridge prerequisite selection. It acquires nothing,
resolves no dependencies, verifies no .deb bytes, and installs nothing. The
result binds one exactly reviewed package row to its authenticated suite
metadata so a later trusted caller can freeze the Go bridge dependency plan
for a freshly inspected host. It is not an install approval, and no live
gateway path consumes it yet.

The signature verifier remains an independently reviewed in-process adapter;
none ships here, so without one this selection refuses and the live path stays
blocked. Never substitute local APT output, a UI hint, or unsigned metadata,
and never weaken signer, expiry, suite, architecture or hash checks to obtain
a selection. See DEBIAN-BRIDGE-DEPENDENCY-INPUT.md.
"""

from dataclasses import dataclass
from datetime import datetime
import json

from debian_index_compare import match_package_inputs
from debian_input_lock import BytePin, decode_lock
from debian_suite_evidence import CooledSuite, ReviewedSuite, SignatureVerifier, build_suite_evidence


SCHEMA = "incus-bridge-dependency-input/v1"
BRIDGE_ROOT = "dnsmasq-base"


@dataclass(frozen=True, slots=True)
class VerifiedBridgePackage:
    """One authenticated binary row selected by the independent reviewed lock."""

    name: str
    version: str
    architecture: str
    filename: str
    payload: BytePin
    suite: str
    inrelease: BytePin
    packages_index: BytePin


@dataclass(frozen=True, slots=True)
class VerifiedBridgeDependencyInput:
    """Authenticated bridge prerequisite selection, not an install approval.

    The carrying document is authoritative only with its independently pinned
    SHA-256, exactly like the reviewed lock bytes it was derived from.
    """

    architecture: str
    snapshot: datetime
    reference_time: datetime
    release_date: datetime
    valid_until: datetime | None
    verified_signer_fingerprints: tuple[str, ...]
    package: VerifiedBridgePackage

    def document(self) -> bytes:
        package = self.package
        doc = {
            "schema": SCHEMA,
            "architecture": self.architecture,
            "snapshot": _timestamp(self.snapshot),
            "reference_time": _timestamp(self.reference_time),
            "release_date": _timestamp(self.release_date),
            "valid_until": _timestamp(self.valid_until) if self.valid_until is not None else None,
            "verified_signer_fingerprints": list(self.verified_signer_fingerprints),
            "packages": [{
                "name": package.name,
                "version": package.version,
                "architecture": package.architecture,
                "filename": package.filename,
                "size": package.payload.size,
                "sha256": package.payload.sha256,
                "suite": package.suite,
                "release_sha256": package.inrelease.sha256,
                "index_sha256": package.packages_index.sha256,
            }],
        }
        return json.dumps(doc, separators=(",", ":"), sort_keys=True).encode("ascii")


def _timestamp(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _need(ok, reason):
    if not ok:
        raise ValueError(reason)


def select_bridge_dependency_input(
    lock_bytes: bytes, *, expected_lock_sha256: str, reviewed: tuple[ReviewedSuite, ...],
    inputs: tuple[CooledSuite, ...], reference_time: datetime, max_snapshot_age,
    verifier: SignatureVerifier,
) -> VerifiedBridgeDependencyInput:
    """Authenticate the reviewed bridge lock and select its exact root row.

    Every trust decision is delegated to build_suite_evidence: the independent
    lock digest, reviewed suite scopes, signature verification, validity
    window and index authentication all refuse there before any selection.
    The reviewed projection for this pass is exactly one native dnsmasq-base
    row; the lock carries no dependency edges, so any wider package set is
    refused rather than projected with invented parent edges.
    """
    indexes = build_suite_evidence(
        lock_bytes, expected_lock_sha256=expected_lock_sha256, reviewed=reviewed,
        inputs=inputs, reference_time=reference_time, max_snapshot_age=max_snapshot_age,
        verifier=verifier,
    )
    lock = decode_lock(lock_bytes)
    matched = match_package_inputs(lock, indexes)
    _need(len(matched) == 1, "exactly one reviewed bridge package required")
    item = matched[0]
    package = item.package
    _need(
        package.name == BRIDGE_ROOT and package.architecture == lock.architecture,
        "reviewed bridge root must be the native dnsmasq-base package",
    )
    index = {entry.codename: entry for entry in indexes}[package.suite]
    _need(
        item.archive == index.archive and item.index_path == index.index_path
        and item.index == index.compressed_index,
        "matched bridge row is not bound to its authenticated index",
    )
    return VerifiedBridgeDependencyInput(
        lock.architecture, lock.snapshot, reference_time,
        index.release_date, index.valid_until, index.verified_signer_fingerprints,
        VerifiedBridgePackage(
            package.name, package.version, package.architecture, package.filename,
            package.payload, package.suite, index.inrelease, index.compressed_index,
        ),
    )

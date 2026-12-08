"""Bind independently reviewed Debian and SQV policy inputs to held custody.

Nothing here executes an artifact or produces VerifiedCleartext. All authority
is supplied by the trusted deployment. A qualified outer supervisor must
separately guarantee the actual executable, loader, dependencies, namespaces,
FD inheritance, child exit and output identity before authenticating anything.
"""
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from debian_bridge_dependency_input import BRIDGE_ROOT
from debian_input_lock import BytePin, SHA256
from debian_suite_evidence import (
    CooledSuite, ReviewedSuite, SignatureWindow, _compare, _prepare_suite_signature_inputs,
)
from sqv_candidate_custody import BorrowedSQVCustody, hold_candidate_sqv
from sqv_staging_fds import _MAX_POLICY


@dataclass(frozen=True, slots=True)
class ReviewedSQVCryptoPolicy:
    """Independent policy pin and explicit policy time; neither comes from the lock."""

    pin: BytePin
    as_of: datetime


@dataclass(frozen=True, slots=True)
class HeldBridgeSQVInput:
    """Borrowed immutable runtime/material inputs, not a verification result."""

    codename: str
    lock_sha256: str
    inrelease_pin: BytePin
    keyring_pin: BytePin
    index_pin: BytePin
    crypto_policy: ReviewedSQVCryptoPolicy
    window: SignatureWindow
    required_primary_fingerprints: tuple[str, ...]
    allowed_primary_fingerprints: tuple[str, ...]
    candidate: BorrowedSQVCustody


def _utc_second(stamp):
    return type(stamp) is datetime and stamp.tzinfo is timezone.utc and not stamp.microsecond


@contextmanager
def hold_reviewed_bridge_sqv_input(
    lock_bytes: bytes, *, expected_lock_sha256: str, reviewed: tuple[ReviewedSuite, ...],
    inputs: tuple[CooledSuite, ...], reference_time: datetime, max_snapshot_age: timedelta,
    codename: str, crypto_policy: ReviewedSQVCryptoPolicy, policy_bytes: bytes,
    outer_manifest, outer_files, outer_aliases, outer_manifest_sha256, outer_aliases_sha256,
    inner_archive, inner_manifest,
) -> Iterator[HeldBridgeSQVInput]:
    """Stage one member of a complete independently reviewed bridge bundle.

    The required signer set determines the SQV threshold. The needed inputs and
    time interval come only from the shared Debian preflight; callers cannot
    supply a replacement keyring, envelope, threshold or time interval.
    Borrowed descriptors are valid only within this context; do not share with
    other readers or close them. The SQV plan's argv is not a launch capability.
    """
    if (
        not _utc_second(reference_time)
        or type(crypto_policy) is not ReviewedSQVCryptoPolicy
        or type(crypto_policy.pin) is not BytePin
        or type(crypto_policy.pin.sha256) is not str
        or not SHA256.fullmatch(crypto_policy.pin.sha256)
        or crypto_policy.pin.sha256 == "0" * 64
        or type(crypto_policy.pin.size) is not int
        or not 0 < crypto_policy.pin.size <= _MAX_POLICY
        or not _utc_second(crypto_policy.as_of)
        or crypto_policy.as_of > reference_time
    ):
        raise ValueError("independent SQV crypto policy pin and time required")
    _compare(policy_bytes, crypto_policy.pin, _MAX_POLICY, "SQV crypto policy")

    lock, prepared = _prepare_suite_signature_inputs(
        lock_bytes, expected_lock_sha256=expected_lock_sha256, reviewed=reviewed,
        inputs=inputs, reference_time=reference_time, max_snapshot_age=max_snapshot_age,
    )
    if len(lock.packages) != 1 or lock.packages[0].name != BRIDGE_ROOT or (
        lock.packages[0].architecture != lock.architecture
    ):
        raise ValueError("expected exactly the native dnsmasq-base prerequisite lock")
    if type(codename) is not str:
        raise ValueError("unknown reviewed SQV suite")
    item = next((row for row in prepared if row.suite.name == codename), None)
    if item is None:
        raise ValueError("unknown reviewed SQV suite")

    window = item.window
    required = item.suite.required_signer_fingerprints
    with hold_candidate_sqv(
        outer_manifest, outer_files, outer_aliases, inner_archive, inner_manifest,
        outer_manifest_sha256=outer_manifest_sha256, outer_aliases_sha256=outer_aliases_sha256,
        policy=policy_bytes, keyring=item.source.keyring, envelope=item.source.inrelease,
        reference_time=window.reference_time, not_before=window.not_before, not_after=window.not_after,
        policy_as_of=crypto_policy.as_of, threshold=len(required),
    ) as candidate:
        yield HeldBridgeSQVInput(
            codename, expected_lock_sha256, item.inrelease_pin, item.keyring_pin, item.index_pin,
            crypto_policy, window, required, item.allowed_primary_signers, candidate,
        )

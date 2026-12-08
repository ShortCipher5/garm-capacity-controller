"""Execute a separately approved static helper over exact offline bridge inputs.

This is the narrow independent verifier mode, not an install or a network
fetch. A root-reviewed deployment must provide the exact source lock, signer
policy, static helper and runtime provenance; there is no default compiler,
launcher, public keyring, configuration discovery, or privilege fallback.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
import os
import signal
import subprocess
import time

from debian_bridge_dependency_input import BRIDGE_ROOT, select_bridge_dependency_input
from debian_input_lock import BytePin, SHA256, assess_declared_timing
from debian_suite_evidence import (
    VerifiedCleartext, _compare, _prepare_suite_signature_inputs,
)
from sqv_bridge_verification_input import ReviewedSQVCryptoPolicy
from sqv_child_lifecycle import _finish_owned_child
from sqv_isolated_plan import _compile_plan
from sqv_primary_signers import parse_primary_signers
from sqv_staging_fds import _MAX_POLICY, stage_candidate
from sqv_static_exec_fd import hold_reviewed_static_bwrap_exec_fd


@dataclass(frozen=True, slots=True)
class ReviewedStaticSQVRuntime:
    """Independent deployment inputs, never values derived from candidate bytes."""

    helper: BytePin
    source_manifest_sha256: str
    expires: datetime


def _utc_second(value):
    return type(value) is datetime and value.tzinfo is timezone.utc and not value.microsecond


def _pin(value):
    return type(value) is str and SHA256.fullmatch(value) and value != "0" * 64


def verify_bridge_dependency_with_static_sqv(
    lock_bytes: bytes, *, expected_lock_sha256: str, reviewed, inputs,
    reference_time: datetime, max_snapshot_age: timedelta,
    runtime: ReviewedStaticSQVRuntime, source_manifest: bytes, static_helper: bytes,
    crypto_policy: ReviewedSQVCryptoPolicy, policy_bytes: bytes,
    inner_archive: bytes, inner_manifest: bytes, seconds: int = 20,
):
    """Return typed offline package evidence only after the exact child is reaped.

    Run as a separate, reviewed verifier process. Its owner establishes trusted
    procfs/current interpreter and no other SIGCHLD waiter. Static loader/DSO
    refusal, a fresh process/namespace, sealed helper/material descriptors,
    fixed sandbox argv, bounded child output and exact exit are required.
    One absolute deadline spans all suite verifications; no weaker retry.
    This function does not issue an install approval or assert live qualification.
    """
    start = time.monotonic()
    began = _wall_time()
    if (type(seconds) is not int or not 0 < seconds <= 30
            or type(runtime) is not ReviewedStaticSQVRuntime
            or type(runtime.helper) is not BytePin
            or not _pin(runtime.source_manifest_sha256)
            or type(source_manifest) is not bytes or not 0 < len(source_manifest) <= 65536
            or not hmac.compare_digest(sha256(source_manifest).hexdigest(), runtime.source_manifest_sha256)
            or not _utc_second(runtime.expires) or not _utc_second(reference_time)
            or not reference_time <= began < runtime.expires
            or type(crypto_policy) is not ReviewedSQVCryptoPolicy
            or type(crypto_policy.pin) is not BytePin or not _pin(crypto_policy.pin.sha256)
            or not _utc_second(crypto_policy.as_of) or crypto_policy.as_of > reference_time
            or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL):
        raise ValueError("independent bridge verifier approval unavailable")
    _compare(policy_bytes, crypto_policy.pin, _MAX_POLICY, "SQV crypto policy")
    lock, prepared = _prepare_suite_signature_inputs(
        lock_bytes, expected_lock_sha256=expected_lock_sha256, reviewed=reviewed,
        inputs=inputs, reference_time=reference_time, max_snapshot_age=max_snapshot_age,
    )
    if len(lock.packages) != 1 or lock.packages[0].name != BRIDGE_ROOT or (
        lock.packages[0].architecture != lock.architecture
    ):
        raise ValueError("exactly one native bridge prerequisite required")
    timing = assess_declared_timing(lock, as_of=began.replace(microsecond=0), max_snapshot_age=max_snapshot_age)
    if not timing.within_declared_window:
        raise ValueError("reviewed Debian snapshot expired before verifier launch")
    deadline = start + seconds
    elapsed = lambda: _valid_runtime_time(deadline, began, runtime.expires)
    with hold_reviewed_static_bwrap_exec_fd(
        static_helper, expected_size=runtime.helper.size, expected_sha256=runtime.helper.sha256,
    ) as helper:
        index = 0

        def verifier(envelope, keyring, window):
            nonlocal index
            if index >= len(prepared) or not elapsed():
                raise ValueError("reviewed verifier window exhausted")
            row = prepared[index]
            if envelope != row.source.inrelease or keyring != row.source.keyring or window != row.window:
                raise ValueError("bridge verification material changed")
            index += 1
            with stage_candidate(inner_archive, inner_manifest, policy=policy_bytes,
                                 keyring=keyring, envelope=envelope) as staged:
                handoff = staged.borrow_handoff()
                plan = _compile_plan(
                    dict(handoff.runtime_fds), handoff.policy_fd, handoff.keyring_fd,
                    handoff.envelope_fd, handoff.cleartext_writer_fd, window.reference_time,
                    window.not_before, window.not_after, crypto_policy.as_of,
                    len(row.suite.required_signer_fingerprints),
                )
                fd = helper.borrow_exec_fd()
                if fd in plan.pass_fds or not elapsed():
                    raise ValueError("invalid or expired verifier custody")
                output = _run_exact_helper(fd, plan, staged, deadline)
            signers = parse_primary_signers(output.stdout)
            if (not elapsed() or not output.cleartext
                    or not set(row.suite.required_signer_fingerprints) <= set(signers) <= set(row.allowed_primary_signers)):
                raise ValueError("reviewed fingerprint or verifier validity mismatch")
            return VerifiedCleartext(output.cleartext, signers)

        result = select_bridge_dependency_input(
            lock_bytes, expected_lock_sha256=expected_lock_sha256, reviewed=reviewed,
            inputs=inputs, reference_time=reference_time, max_snapshot_age=max_snapshot_age,
            verifier=verifier,
        )
    if index != len(prepared) or not elapsed():
        raise ValueError("incomplete or stale verifier result")
    if result.valid_until is not None and _wall_time() >= result.valid_until:
        raise ValueError("reviewed Debian suite expired before handoff")
    return result


def _wall_time():
    return datetime.now(timezone.utc)


def _valid_runtime_time(deadline, start, expires):
    return time.monotonic() < deadline and start <= _wall_time() < expires


def _run_exact_helper(fd, plan, stage, deadline):
    # /proc/self/fd names our held sealed inode, not a filesystem executable.
    # The argv[0] bwrap label does not participate in resolution.
    child = subprocess.Popen(
        plan.argv, executable=f"/proc/self/fd/{fd}", cwd="/", env={"LC_ALL": "C"},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        close_fds=True, pass_fds=(fd, *plan.pass_fds), start_new_session=True,
    )
    return _finish_owned_child(child, stage, deadline=deadline)

"""Dormant protected runner-image preflight with exact upstream archive provenance.

Inputs and policy must come from the protected build's independent approval,
not a request, package, or result file. The offline verifier checks an exact
raw archive subject, never the same release's OCI image. There is no verifier
or policy default, activation, import, boot or deployment authority.
"""

from dataclasses import dataclass
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import time

import preflight_artifacts


REPOSITORY = "actions/runner"
REPOSITORY_ID = "184286875"
ISSUER = "https://token.actions.githubusercontent.com"
PREDICATE = "https://slsa.dev/provenance/v1"
ARCHIVE_NAME = re.compile(r"actions-runner-linux-x64-([0-9]+\.[0-9]+\.[0-9]+)\.tar\.gz", re.ASCII)
SIGNER_PATH = re.compile(r"github\.com/actions/runner/\.github/workflows/[A-Za-z0-9_-]{1,80}\.ya?ml", re.ASCII)
COMMIT = re.compile(r"[0-9a-f]{40}")
SOURCE_REF = re.compile(r"refs/(heads|tags)/[A-Za-z0-9][A-Za-z0-9_.\/-]{0,175}", re.ASCII)
MAX_METADATA = 8 << 20
MAX_ARCHIVE = 1 << 30
MAX_GH = 128 << 20
WALL = 90


@dataclass(frozen=True, slots=True)
class ArchivePolicy:
    """Out-of-band release review, not signer authority created by the inputs."""

    archive_name: str
    archive_size: int
    archive_sha256: str
    bundle_sha256: str
    trusted_root_sha256: str
    cli_sha256: str
    signer_workflow: str
    signer_commit: str
    source_ref: str
    source_commit: str
    worker_uid: int


@dataclass(frozen=True, slots=True)
class VerifiedImageInputs:
    """Exact archive provenance + existing independent image pins, not signature on the image."""

    archive_sha256: str
    archive_bundle_sha256: str
    rootfs_sha256: str
    metadata_sha256: str
    deployment_authority: str = "none"


def _need(value):
    if not value:
        raise ValueError("protected runner archive provenance refused")


def _source(policy):
    _need(type(policy) is ArchivePolicy)
    _need(
        type(policy.archive_name) is str and len(policy.archive_name) <= 128 and ARCHIVE_NAME.fullmatch(policy.archive_name)
        and type(policy.archive_size) is int and 0 < policy.archive_size <= MAX_ARCHIVE
        and all(preflight_artifacts.pinned_hash(x) for x in (
            policy.archive_sha256, policy.bundle_sha256, policy.trusted_root_sha256, policy.cli_sha256,
        ))
        and type(policy.signer_workflow) is str and SIGNER_PATH.fullmatch(policy.signer_workflow)
        and all(type(x) is str and COMMIT.fullmatch(x) and x != "0" * 40 for x in (
            policy.signer_commit, policy.source_commit,
        ))
        and type(policy.source_ref) is str and SOURCE_REF.fullmatch(policy.source_ref)
        and ".." not in policy.source_ref and "//" not in policy.source_ref
        and type(policy.worker_uid) is int and 0 < policy.worker_uid < (1 << 31)
    )


def _identity(fd):
    entry = os.fstat(fd)
    _need(stat.S_ISREG(entry.st_mode) and not entry.st_mode & 0o7000 and entry.st_size > 0)
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    _need(flags & os.O_ACCMODE == os.O_RDONLY and not flags & getattr(os, "O_PATH", 0))
    return (entry.st_dev, entry.st_ino, entry.st_size, entry.st_mode, entry.st_uid, entry.st_gid,
            entry.st_mtime_ns, entry.st_ctime_ns)


def _digest(fd, size, deadline):
    digest = hashlib.sha256()
    offset = 0
    while offset < size:
        _need(time.monotonic() < deadline)
        block = os.pread(fd, min(256 << 10, size - offset), offset)
        _need(bool(block))
        digest.update(block)
        offset += len(block)
    _need(os.pread(fd, 1, size) == b"" and time.monotonic() < deadline)
    return digest.hexdigest()


def _measure(fd, expected, budget, deadline, *, size=None, cli=False):
    before = _identity(fd)
    _need(os.fstatvfs(fd).f_flag & os.ST_RDONLY)
    _need(0 < before[2] <= budget and (size is None or before[2] == size))
    if cli:
        _need(before[4:6] == (0, 0) and before[3] & 0o001 and not before[3] & 0o022
              and os.pread(fd, 4, 0) == b"\x7fELF")
    _need(hmac.compare_digest(_digest(fd, before[2], deadline), expected) and _identity(fd) == before)
    return before


def _isolated(uid):
    # The independent conductor owns the secret-free VM, network namespace,
    # verified runtime libraries, and immutable read-only input mounts. An
    # observation here is refusal evidence, not substitute custody.
    _need(os.getresuid() == (uid,) * 3 and not os.getgroups())
    _need(set(os.listdir("/sys/class/net")) == {"lo"})
    with open("/proc/self/status", encoding="ascii") as status:
        rows = dict((k, v.strip()) for line in status if ":" in line for k, v in [line.split(":", 1)])
    _need(rows.get("NoNewPrivs") == "1" and all(rows.get(k) and int(rows[k], 16) == 0 for k in (
        "CapEff", "CapPrm", "CapAmb",
    )))


def _command(cli, archive, bundle, trusted_root, policy):
    binary, subject, evidence, trust = (f"/proc/self/fd/{fd}" for fd in (cli, archive, bundle, trusted_root))
    return (
        binary, "attestation", "verify", subject, "--repo", REPOSITORY,
        "--signer-workflow", policy.signer_workflow,
        "--signer-digest", policy.signer_commit, "--source-digest", policy.source_commit,
        "--source-ref", policy.source_ref, "--cert-oidc-issuer", ISSUER,
        "--predicate-type", PREDICATE, "--deny-self-hosted-runners", "--digest-alg", "sha256",
        "--bundle", evidence, "--custom-trusted-root", trust, "--format", "json",
    )


def _verify_process(cli, archive, bundle, trusted_root, policy, deadline):
    remaining = deadline - time.monotonic()
    _need(remaining > 0)
    command = _command(cli, archive, bundle, trusted_root, policy)
    process = subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        pass_fds=(cli, archive, bundle, trusted_root), close_fds=True, start_new_session=True,
        cwd="/", env={"HOME": "/nonexistent", "PATH": "/nonexistent", "LC_ALL": "C",
                      "GH_CONFIG_DIR": "/nonexistent", "GH_NO_UPDATE_NOTIFIER": "1",
                      "GH_PROMPT_DISABLED": "1", "GH_TELEMETRY": "0"},
    )
    try:
        data = bytearray()
        with selectors.DefaultSelector() as ready:
            ready.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                _need(remaining > 0 and ready.select(remaining))
                chunk = os.read(process.stdout.fileno(), min(64 << 10, MAX_METADATA + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                _need(len(data) <= MAX_METADATA)
        remaining = deadline - time.monotonic()
        _need(remaining > 0 and process.wait(timeout=remaining) == 0 and time.monotonic() < deadline)
        return bytes(data)
    except BaseException:
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                # The independently isolated runner must destroy the VM on
                # failure even if a kernel task cannot be reaped immediately.
                pass
        raise
    finally:
        process.stdout.close()


def _result(raw, policy):
    # Only output read from the measured verifier process reaches this parser.
    # No on-disk verification report or opaque status can substitute.
    _need(type(raw) is bytes and 0 < len(raw) <= MAX_METADATA)
    files = json.loads(raw, object_pairs_hook=preflight_artifacts.unique_pairs)
    _need(type(files) is list and len(files) == 1 and type(files[0]) is dict)
    result = files[0]["verificationResult"]
    certificate = result["signature"]["certificate"]
    statement = result["statement"]
    _need(
        certificate["sourceRepositoryIdentifier"] == REPOSITORY_ID
        and statement["_type"] == "https://in-toto.io/Statement/v1"
        and statement["predicateType"] == PREDICATE
        and type(result["verifiedTimestamps"]) is list and bool(result["verifiedTimestamps"]),
    )
    # Fail closed if any statement contains a different/additional subject;
    # in particular do not accept an OCI URI, manifest digest or tag.
    expected = {"name": policy.archive_name, "digest": {"sha256": policy.archive_sha256}}
    _need(statement["subject"] == [expected])


def check_attested_runner_image(
    *, policy: ArchivePolicy | None = None, archive_fd: int | None = None, bundle_fd: int | None = None,
    trusted_root_fd: int | None = None, verifier_fd: int | None = None, assembly: Path, lock: Path,
    lock_pin: str, commit: str, upstream: dict, image_pins: dict, stage_lock: Path, stage_lock_pin: str,
) -> VerifiedImageInputs:
    """Opt-in offline preflight for original archive subject and separately pinned image bytes.

    Disabled by default, including if a qualified verifier/input custody is
    unavailable. This function does not sign or build anything and never uses
    the public API, mutable tag, OCI proof, or release-note hash as a fallback.
    """
    _source(policy)
    fds = (verifier_fd, archive_fd, bundle_fd, trusted_root_fd)
    _need(all(type(fd) is int and 3 <= fd < 1 << 31 for fd in fds) and len(set(fds)) == 4)
    _need(type(upstream) is dict and set(upstream) == {"base_rootfs", "go_toolchain"})
    deadline = time.monotonic() + WALL
    try:
        _isolated(policy.worker_uid)
        cli_identity = _measure(verifier_fd, policy.cli_sha256, MAX_GH, deadline, cli=True)
        archive_identity = _measure(archive_fd, policy.archive_sha256, MAX_ARCHIVE, deadline, size=policy.archive_size)
        bundle_identity = _measure(bundle_fd, policy.bundle_sha256, MAX_METADATA, deadline)
        trust_identity = _measure(trusted_root_fd, policy.trusted_root_sha256, MAX_METADATA, deadline)
        identities = (cli_identity, archive_identity, bundle_identity, trust_identity)
        _need(len({identity[:2] for identity in identities}) == 4)
        _result(_verify_process(*fds, policy, deadline), policy)
        _need(tuple(_identity(fd) for fd in fds) == identities)
        preflight_artifacts._check_held_stage(
            assembly, lock, lock_pin, commit, upstream, image_pins, policy.archive_sha256,
            ARCHIVE_NAME.fullmatch(policy.archive_name)[1], policy.archive_size, archive_fd=archive_fd,
            stage_lock_path=stage_lock, stage_lock_pin=stage_lock_pin, deadline=deadline,
        )
        _need(tuple(_identity(fd) for fd in fds) == identities and time.monotonic() < deadline)
        return VerifiedImageInputs(policy.archive_sha256, policy.bundle_sha256,
                                   image_pins["rootfs"], image_pins["metadata"])
    except (LookupError, OSError, TypeError, ValueError, RecursionError, subprocess.SubprocessError):
        raise ValueError("protected runner archive provenance refused") from None

"""Protected commissioning handoff, delivery staging, and lost-result recovery."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent / "issuance"))

import issue as clean_issue

OBSERVATION_SCHEMA = "garm-tier2-clean-instance-launch-observation/v1"
DELIVERY_SCHEMA = "garm-tier2-clean-instance-delivery/v1"
ALLOWED_CHANNELS = frozenset(("provider_serial_console", "hypervisor_out_of_band", "commissioned_provisioner_control"))
DISALLOWED_ROLES = frozenset(("image_builder", "candidate_host", "unreviewed"))
HOST_RECEIPT_TARGET_PATH = "/etc/garm/tier2-clean-host.json"
MAX_OBSERVATION_AGE = dt.timedelta(hours=1)
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


class HandoffRefused(ValueError):
    pass


def need(condition, reason="commissioning handoff refused"):
    if not condition:
        raise HandoffRefused(reason)


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _protected_dir(path):
    fd = os.open(path, FLAGS | os.O_DIRECTORY)
    try:
        st = os.fstat(fd)
        need(st.st_uid in (0, os.geteuid()) and st.st_mode & 0o022 == 0, "unprotected directory")
        return st
    finally:
        os.close(fd)


def _read_pinned(root_fd, name, expected_pin):
    try:
        return clean_issue.read(root_fd, name, expected_pin)
    except (OSError, ValueError) as exc:
        raise HandoffRefused("pinned handoff input rejected") from exc


def _exact_json(raw, keys):
    try:
        return clean_issue.exact(raw, keys)
    except (OSError, ValueError) as exc:
        raise HandoffRefused("non-canonical handoff JSON") from exc


def prepare_launch_review(bundle, *, artifact_receipt_pin, launch_observation_pin,
                          clock=lambda: dt.datetime.now(dt.timezone.utc)):
    """Bind an independently pinned artifact receipt and original launch observation into launch-review.json."""
    try:
        artifact_pin = clean_issue.pin(artifact_receipt_pin)
        obs_pin = clean_issue.pin(launch_observation_pin)
    except ValueError as exc:
        raise HandoffRefused("invalid independent pin") from exc
    need(artifact_pin != obs_pin, "artifact and observation pins must be independent")

    root = os.open(bundle, FLAGS | os.O_DIRECTORY)
    try:
        st = os.fstat(root)
        need(clean_issue.protected(st), "bundle directory must be owner-protected")
        artifact_raw = _read_pinned(root, "artifact-receipt.json", artifact_pin)
        obs_raw = _read_pinned(root, "launch-observation.json", obs_pin)
    finally:
        os.close(root)

    artifact = _exact_json(
        artifact_raw,
        ("schema", "status", *clean_issue.TIES, *clean_issue.PACKAGES, "deployment_authorized"),
    )
    need(artifact["schema"] == clean_issue.ARTIFACT and artifact["status"] == "prepared_artifacts_verified"
         and artifact["deployment_authorized"] is False, "unverified artifact receipt")

    obs = _exact_json(
        obs_raw,
        ("schema", "artifact_receipt_sha256", "image_sha256", "instance_id", "target_id",
         "ssh_host_key", "machine_id_sha256", "boot_id", "observation_channel",
         "reviewer_role", "first_boot_unique", "observed_at", "issued_at", "expires_at"),
    )
    need(obs["schema"] == OBSERVATION_SCHEMA, "unsupported observation schema")
    need(obs["artifact_receipt_sha256"] == artifact_pin and obs["image_sha256"] == artifact["image_sha256"],
         "observation does not bind exact pinned artifact receipt and image")
    need(obs["observation_channel"] in ALLOWED_CHANNELS,
         "launch observation must come from an approved control channel, never image import or guest self-report")
    role = obs["reviewer_role"]
    need(type(role) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", role) is not None
         and role not in DISALLOWED_ROLES, "reviewer role cannot be builder or candidate")
    need(obs["first_boot_unique"] is True, "first-boot uniqueness must be positively confirmed")

    now = clock()
    try:
        observed = clean_issue.timestamp(obs["observed_at"])
        issued = clean_issue.timestamp(obs["issued_at"])
        expires = clean_issue.timestamp(obs["expires_at"])
        for key in ("instance_id", "target_id"):
            clean_issue.need(type(obs[key]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", obs[key]) is not None)
        clean_issue.host_key(obs["ssh_host_key"])
        clean_issue.pin(obs["machine_id_sha256"])
        boot = obs["boot_id"]
        clean_issue.need(type(boot) is str and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot) is not None
                         and boot != "00000000-0000-0000-0000-000000000000")
    except ValueError as exc:
        raise HandoffRefused("invalid observed instance identity or timestamps") from exc

    need(observed <= issued <= now < expires, "stale or expired launch observation cannot mint a fresh review")
    need(issued - observed <= MAX_OBSERVATION_AGE, "launch observation is too old relative to issuance")
    need(expires - issued <= dt.timedelta(hours=24), "issuance validity window exceeds 24 hours")

    review_doc = {
        "schema": clean_issue.LAUNCH,
        "artifact_receipt_sha256": artifact_pin,
        **{k: artifact[k] for k in (*clean_issue.TIES, *clean_issue.PACKAGES)},
        **{k: obs[k] for k in (*clean_issue.IDENTITY, *clean_issue.TIMES)},
    }
    review_raw = clean_issue.encode(review_doc, sorted_keys=True) + b"\n"
    return {
        "launch_review": review_raw.decode("ascii"),
        "launch_review_sha256": _digest(review_raw),
        "deployment_authorized": False,
    }


def _extract_identity_tuple(host_receipt_raw):
    obj = _exact_json(
        host_receipt_raw,
        ("schema", "artifact_receipt_sha256", "launch_review_sha256",
         *clean_issue.TIES, *clean_issue.IDENTITY, *clean_issue.PACKAGES, *clean_issue.TIMES),
    )
    need(obj["schema"] == clean_issue.ISSUANCE, "unexpected host receipt schema")
    return {
        "instance_id": obj["instance_id"],
        "target_id": obj["target_id"],
        "boot_id": obj["boot_id"],
        "machine_id_sha256": obj["machine_id_sha256"],
        "ssh_host_key": obj["ssh_host_key"],
    }


def verify_first_boot_uniqueness(candidate_receipt_raw, prior_receipt_raws):
    """Refuse if another instance shares instance_id, boot_id, machine_id_sha256, or ssh_host_key."""
    cand = _extract_identity_tuple(candidate_receipt_raw)
    cand_digest = _digest(candidate_receipt_raw)
    for raw in prior_receipt_raws:
        if _digest(raw) == cand_digest:
            continue  # Exact same receipt (idempotent recovery) is handled separately.
        prior = _extract_identity_tuple(raw)
        for field in ("instance_id", "boot_id", "machine_id_sha256", "ssh_host_key"):
            need(cand[field] != prior[field], f"first-boot identity collision on {field}")


def _write_or_recover_exact(dest_dir, name, expected_bytes, mode=0o600):
    """Atomically write a protected file, or verify an existing exact copy without overwriting."""
    dest = Path(dest_dir) / name
    try:
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    except FileExistsError:
        fd = os.open(dest, FLAGS)
        try:
            st = os.fstat(fd)
            need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
                 st.st_uid in (0, os.geteuid()) and stat.S_IMODE(st.st_mode) == mode and
                 st.st_size == len(expected_bytes), f"existing {name} metadata mismatch on recovery")
            existing = os.pread(fd, len(expected_bytes) + 1, 0)
            need(existing == expected_bytes, f"existing {name} bytes differ; refusing overwrite")
            after = os.fstat(fd)
            named = os.stat(dest, follow_symlinks=False)
            need(clean_issue.stable(st) == clean_issue.stable(after) == clean_issue.stable(named),
                 f"existing {name} drifted during recovery")
            return "recovered"
        finally:
            os.close(fd)

    try:
        os.fchmod(fd, mode)
        view = memoryview(expected_bytes)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            need(n > 0, f"short write for {name}")
            written += n
        os.fsync(fd)
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
             stat.S_IMODE(st.st_mode) == mode and st.st_size == len(expected_bytes),
             f"post-write verification failed for {name}")
    finally:
        os.close(fd)
    dir_fd = os.open(dest_dir, FLAGS | os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    return "written"


def deliver_issuance(bundle, controller_dir, host_delivery_dir, *,
                     artifact_receipt_pin, launch_review_pin,
                     prior_host_receipts=(),
                     clock=lambda: dt.datetime.now(dt.timezone.utc)):
    """Verify pinned issuance, enforce first-boot uniqueness, and stage controller + host delivery files."""
    _protected_dir(controller_dir)
    _protected_dir(host_delivery_dir)
    try:
        issued = clean_issue.issue(bundle, artifact_receipt_pin, launch_review_pin, clock=clock)
    except (OSError, ValueError) as exc:
        raise HandoffRefused("issuance verification failed") from exc

    host_bytes = issued["host_receipt"].encode("ascii")
    baseline_bytes = issued["controller_baseline"].encode("ascii")
    need(_digest(host_bytes) == issued["host_provision_sha256"] and
         _digest(baseline_bytes) == issued["controller_baseline_sha256"], "issuance digest inconsistency")

    verify_first_boot_uniqueness(host_bytes, prior_host_receipts)
    ident = _extract_identity_tuple(host_bytes)

    delivery_manifest = {
        "schema": DELIVERY_SCHEMA,
        "target_id": ident["target_id"],
        "instance_id": ident["instance_id"],
        "boot_id": ident["boot_id"],
        "machine_id_sha256": ident["machine_id_sha256"],
        "ssh_host_key": ident["ssh_host_key"],
        "host_receipt_target_path": HOST_RECEIPT_TARGET_PATH,
        "host_receipt_required_uid": 0,
        "host_receipt_required_mode": "0400",
        "host_provision_sha256": issued["host_provision_sha256"],
        "controller_baseline_sha256": issued["controller_baseline_sha256"],
        "deployment_authorized": False,
    }
    manifest_bytes = clean_issue.encode(delivery_manifest, sorted_keys=True) + b"\n"

    statuses = [
        _write_or_recover_exact(controller_dir, "clean-baseline.json", baseline_bytes, mode=0o600),
        _write_or_recover_exact(controller_dir, "host-receipt.json", host_bytes, mode=0o600),
        _write_or_recover_exact(host_delivery_dir, "tier2-clean-host.json", host_bytes, mode=0o600),
        _write_or_recover_exact(host_delivery_dir, "delivery-manifest.json", manifest_bytes, mode=0o600),
    ]
    if all(s == "written" for s in statuses):
        status = "delivered"
    elif all(s == "recovered" for s in statuses):
        status = "recovered_existing_exact"
    else:
        status = "recovered_partial_exact"

    controller_path = Path(controller_dir).resolve()
    return {
        "status": status,
        "target_id": ident["target_id"],
        "instance_id": ident["instance_id"],
        "host_provision_sha256": issued["host_provision_sha256"],
        "controller_baseline_sha256": issued["controller_baseline_sha256"],
        "delivery_manifest_sha256": _digest(manifest_bytes),
        "controller_clean_baseline_config": {
            "file": str(controller_path / "clean-baseline.json"),
            "sha256": issued["controller_baseline_sha256"],
            "host_receipt_file": str(controller_path / "host-receipt.json"),
        },
        "deployment_authorized": False,
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="command", required=True)

    prep = sub.add_parser("prepare-launch-review")
    prep.add_argument("bundle")
    prep.add_argument("--artifact-receipt-sha256", required=True)
    prep.add_argument("--launch-observation-sha256", required=True)

    deliver = sub.add_parser("deliver")
    deliver.add_argument("bundle")
    deliver.add_argument("--controller-dir", required=True)
    deliver.add_argument("--host-delivery-dir", required=True)
    deliver.add_argument("--artifact-receipt-sha256", required=True)
    deliver.add_argument("--launch-review-sha256", required=True)
    deliver.add_argument("--prior-host-receipt", action="append", default=[])

    args = cli.parse_args()
    try:
        if args.command == "prepare-launch-review":
            out = prepare_launch_review(
                args.bundle,
                artifact_receipt_pin=args.artifact_receipt_sha256,
                launch_observation_pin=args.launch_observation_sha256,
            )
        else:
            priors = []
            for path in args.prior_host_receipt:
                fd = os.open(path, FLAGS)
                try:
                    st = os.fstat(fd)
                    need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= clean_issue.LIMIT, "invalid prior receipt")
                    priors.append(os.pread(fd, st.st_size, 0))
                finally:
                    os.close(fd)
            out = deliver_issuance(
                args.bundle,
                args.controller_dir,
                args.host_delivery_dir,
                artifact_receipt_pin=args.artifact_receipt_sha256,
                launch_review_pin=args.launch_review_sha256,
                prior_host_receipts=priors,
            )
    except (OSError, ValueError, RecursionError):
        print("Commissioning handoff refused: verify independent pins, first-boot uniqueness, and protected paths.",
              file=sys.stderr)
        return 1
    print(clean_issue.encode(out, sorted_keys=True).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

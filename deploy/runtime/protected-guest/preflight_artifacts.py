#!/usr/bin/env python3
"""Read-only byte/provenance-pin preflight; never imports, boots or qualifies an image."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

import assemble

HEX = re.compile(r"[0-9a-f]{64}\Z")
RECEIPT = {
    "source_commit", "reviewed_lock_sha256", "input_digests", "init_sha256",
    "runner_release", "runner_uid", "runner_gid", "runner_bundle_sha256",
    "rootfs_sha256", "metadata_sha256", "boot_qualified",
    "vendor_signature_verified_by_builder",
}
INPUTS = ("base_rootfs", "runner_archive", "go_toolchain")


def need(ok, label):
    if not ok:
        raise ValueError(label)


def pinned_hash(value):
    return isinstance(value, str) and bool(HEX.fullmatch(value)) and value != "0" * 64


def open_regular(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ValueError("missing or inaccessible regular input") from exc
    try:
        need(stat.S_ISREG(os.fstat(fd).st_mode), "missing or nonregular input")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _check_clock(deadline):
    # This local guard complements, not replaces, the qualified executor's
    # outer wall timeout for a kernel read that does not return.
    need(deadline is None or time.monotonic() < deadline, "artifact preflight deadline expired")


def _identity(fd):
    entry = os.fstat(fd)
    need(stat.S_ISREG(entry.st_mode), "missing or nonregular input")
    return (entry.st_dev, entry.st_ino, entry.st_size, entry.st_mode,
            entry.st_nlink, entry.st_mtime_ns, entry.st_ctime_ns)


def _read_extent(fd, consume, *, maximum=None, exact=None, deadline=None):
    """Read only the initially held extent, never chase an extending input."""
    _check_clock(deadline)
    before = _identity(fd)
    extent = before[2]
    need(extent >= 0 and (exact is None or extent == exact), "held artifact extent mismatch")
    need(maximum is None or extent <= maximum, "oversize artifact input")
    offset = 0
    while offset < extent:
        _check_clock(deadline)
        data = os.pread(fd, min(256 << 10, extent - offset), offset)
        need(bool(data), "held artifact ended early")
        offset += len(data)
        consume(data)
    _check_clock(deadline)
    need(os.pread(fd, 1, extent) == b"" and _identity(fd) == before,
         "held artifact changed while read")
    _check_clock(deadline)


def digest(path, *, deadline=None):
    _check_clock(deadline)
    with open_regular(path) as stream:
        value = hashlib.sha256()
        _read_extent(stream.fileno(), value.update, deadline=deadline)
        return value.hexdigest()


def unique_pairs(values):
    pairs = dict(values)
    need(len(pairs) == len(values), "duplicate JSON field")
    return pairs


def read_bytes(path, limit, *, deadline=None):
    _check_clock(deadline)
    with open_regular(path) as stream:
        data = bytearray()
        _read_extent(stream.fileno(), data.extend, maximum=limit, deadline=deadline)
    return bytes(data)


def read_json(path, limit, *, deadline=None):
    raw = read_bytes(path, limit, deadline=deadline)
    decoded = json.loads(raw, object_pairs_hook=unique_pairs)
    _check_clock(deadline)
    return raw, decoded


def check(assembly, lock_path, lock_pin, commit, upstream, image_pins, *,
          stage_lock_path=None, stage_lock_pin=None):
    _check(assembly, lock_path, lock_pin, commit, upstream, image_pins,
           stage_lock_path=stage_lock_path, stage_lock_pin=stage_lock_pin)


def _check_held_stage(assembly, lock_path, lock_pin, commit, upstream, image_pins,
                         archive_sha256, release, archive_size, *, archive_fd, stage_lock_path, stage_lock_pin,
                         deadline):
    """Consume the exact held archive bytes; this checks no signature by itself."""
    need(pinned_hash(archive_sha256) and type(release) is str and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", release)
         and type(archive_fd) is int and archive_fd >= 3
         and type(archive_size) is int and 0 < archive_size <= 1 << 30
         and type(deadline) in (int, float) and 0 < deadline < float("inf")
         and type(upstream) is dict and set(upstream) == {"base_rootfs", "go_toolchain"},
         "missing exact held release source")
    _check(assembly, lock_path, lock_pin, commit, upstream, image_pins,
           stage_lock_path=stage_lock_path, stage_lock_pin=stage_lock_pin,
           held_archive=(archive_fd, archive_sha256, release, archive_size), deadline=deadline)


def _held_archive_digest(fd, expected_size, *, deadline=None):
    value = hashlib.sha256()
    _read_extent(fd, value.update, exact=expected_size, deadline=deadline)
    return value.hexdigest()


def _check(assembly, lock_path, lock_pin, commit, upstream, image_pins, *,
           stage_lock_path=None, stage_lock_pin=None, held_archive=None, deadline=None):
    _check_clock(deadline)
    need(assembly.is_dir() and not assembly.is_symlink(), "invalid assembly directory")
    need(pinned_hash(lock_pin) and re.fullmatch(r"[0-9a-f]{40}", commit), "unreviewed lock or source")
    lock_raw, lock = read_json(lock_path, assemble.MAX_LOCK_BYTES, deadline=deadline)
    need(isinstance(lock, dict) and hashlib.sha256(lock_raw).hexdigest() == lock_pin, "lock digest mismatch")
    schema = lock.get("schema")
    need(schema in ("protected-guest-assembly-v1", *assemble.VERSIONED_ASSEMBLIES) and lock.get("commit") == commit,
         "lock source/schema mismatch")
    if held_archive is not None:
        need(schema in assemble.VERSIONED_ASSEMBLIES and lock.get("runner_release") == held_archive[2],
             "held archive release or assembly v3 scope mismatch")
    v3_fields = {}
    if schema in assemble.VERSIONED_ASSEMBLIES:
        need(stage_lock_path is not None and pinned_hash(stage_lock_pin), "missing independently pinned runner stage lock")
        # Keep the established unsigned diagnostic's stage-lock exception
        # contract. Qualified intake must share the verifier's original wall.
        stage_raw = (assemble.read_stage_lock(stage_lock_path) if deadline is None else
                     read_bytes(stage_lock_path, assemble.MAX_LOCK_BYTES, deadline=deadline))
        plan = assemble.prepare_v3(lock, stage_raw, stage_lock_pin, commit)
        v3_fields = assemble.v3_receipt_fields(lock, plan)
        _check_clock(deadline)
    else:
        need(stage_lock_path is None and stage_lock_pin is None, "runner stage lock is only valid for assembly v3")
    _, receipt = read_json(assembly / "assembly-receipt.json", 16384, deadline=deadline)
    need(isinstance(receipt, dict) and set(receipt) == RECEIPT | v3_fields.keys(), "unexpected receipt fields")
    if v3_fields:
        # Canonical JSON comparison keeps bool/float distinct from reviewed
        # integral metadata, unlike Python's plain equality.
        reviewed_fields = v3_fields | {k: lock[k] for k in ("runner_uid", "runner_gid")}
        observed_fields = {k: receipt[k] for k in reviewed_fields}
        need(json.dumps(observed_fields, sort_keys=True) == json.dumps(reviewed_fields, sort_keys=True),
             "v3 receipt staging, layout or profile mismatch")
    need(receipt["source_commit"] == commit and receipt["reviewed_lock_sha256"] == lock_pin, "receipt provenance mismatch")
    need(receipt["boot_qualified"] is False and receipt["vendor_signature_verified_by_builder"] is False, "misleading qualification claim")
    for field in ("runner_release", "runner_uid", "runner_gid", "runner_bundle_sha256"):
        need(receipt[field] == lock.get(field), "runner receipt pin mismatch")
    need(pinned_hash(receipt["runner_bundle_sha256"]), "missing runner bundle pin")
    init = lock.get("files", {}).get("usr/lib/garm-capacity/protected-init", {})
    need(pinned_hash(init.get("sha256")) and init["sha256"] == receipt["init_sha256"] and init.get("mode") == "0555", "init receipt pin mismatch")
    pins = lock.get("input_digests")
    need(isinstance(pins, dict) and set(pins) == set(INPUTS) and pins == receipt["input_digests"], "missing or inconsistent input pins")
    for name in INPUTS:
        need(pinned_hash(pins[name]), f"missing input pin: {name}")
        if name == "runner_archive" and held_archive is not None:
            archive_fd, attested_sha256, _, attested_size = held_archive
            need(pins[name] == attested_sha256 and _held_archive_digest(archive_fd, attested_size, deadline=deadline) == attested_sha256,
                 "held archive not bound to the assembly lock")
        else:
            need(digest(upstream[name], deadline=deadline) == pins[name], f"input digest mismatch: {name}")
    for name in ("rootfs", "metadata"):
        pin = image_pins[name]
        need(pinned_hash(pin) and receipt[f"{name}_sha256"] == pin and digest(assembly / f"{name}.tar", deadline=deadline) == pin, f"assembly digest mismatch: {name}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--assembly", type=Path, required=True)
    p.add_argument("--lock", type=Path, required=True)
    p.add_argument("--expected-lock-sha256", required=True)
    p.add_argument("--expected-commit", required=True)
    for key in INPUTS:
        p.add_argument("--" + key.replace("_", "-"), type=Path, required=True)
    p.add_argument("--expected-rootfs-sha256", required=True)
    p.add_argument("--expected-metadata-sha256", required=True)
    p.add_argument("--runner-stage-lock", type=Path, help="assembly v3 only: separately reviewed stage-v3 lock")
    p.add_argument("--expected-runner-stage-lock-sha256", help="expected stage lock SHA-256 from independent review")
    a = p.parse_args()
    try:
        check(a.assembly, a.lock, a.expected_lock_sha256, a.expected_commit,
              {k: getattr(a, k) for k in INPUTS},
              {"rootfs": a.expected_rootfs_sha256, "metadata": a.expected_metadata_sha256},
              stage_lock_path=a.runner_stage_lock, stage_lock_pin=a.expected_runner_stage_lock_sha256)
    except (OSError, KeyError, AttributeError, TypeError, ValueError) as exc:
        p.exit(1, f"Artifact preflight refused: {exc}\n")
    print("Artifact bytes and independent pins match. Vendor signatures, boot, owner, STOP and metrics remain unqualified.")


if __name__ == "__main__":
    main()

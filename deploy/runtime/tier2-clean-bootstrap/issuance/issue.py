"""Render independently pinned per-instance commissioning evidence offline."""
import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import stat
import sys

ARTIFACT = "garm-tier2-clean-bootstrap-receipt/v1"
LAUNCH = "garm-tier2-clean-instance-launch-review/v1"
ISSUANCE = "garm-tier2-clean-instance-issuance/v1"
TIES = ("profile_sha256", "image_sha256", "inspection_sha256", "recipe_sha256")
PACKAGES = ("incus_version", "dnsmasq_base_version")
IDENTITY = ("instance_id", "target_id", "ssh_host_key", "machine_id_sha256", "boot_id")
TIMES = ("issued_at", "expires_at")
LIMIT = 8192
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


class Refused(ValueError):
    pass


def need(condition):
    if not condition:
        raise Refused("prepared issuance refused")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(value):
    need(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None and value != "0" * 64)
    return value


def encode(doc, *, sorted_keys=False):
    return json.dumps(doc, sort_keys=sorted_keys, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def exact(raw, keys):
    def unique(pairs):
        doc = dict(pairs)
        need(len(doc) == len(pairs))
        return doc

    def reject(_):
        raise Refused("unsupported JSON number")

    obj = json.loads(raw.decode("ascii"), object_pairs_hook=unique, parse_constant=reject, parse_float=reject)
    need(type(obj) is dict and set(obj) == set(keys))
    need(raw == encode(obj, sorted_keys=True) + b"\n")
    return obj


def stable(meta):
    return (meta.st_dev, meta.st_ino, meta.st_mode, meta.st_uid, meta.st_gid, meta.st_nlink,
            meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns)


def protected(meta):
    return meta.st_uid in (0, os.geteuid()) and not meta.st_mode & 0o022


def read(root, name, expected):
    fd = os.open(name, FLAGS, dir_fd=root)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and protected(before) and before.st_nlink == 1
             and 0 < before.st_size <= LIMIT)
        raw = os.pread(fd, before.st_size, 0)
        need(len(raw) == before.st_size and not os.pread(fd, 1, before.st_size)
             and digest(raw) == expected)
        need(stable(before) == stable(os.fstat(fd))
             == stable(os.stat(name, dir_fd=root, follow_symlinks=False)))
        return raw
    finally:
        os.close(fd)


def package_version(value, incus=False):
    need(type(value) is str and 0 < len(value) <= 80)
    match = re.fullmatch(r"(?:[0-9]+:)?([0-9][A-Za-z0-9.+~-]*)", value)
    need(match is not None and not value.endswith("-"))
    if incus:
        need(re.match(r"[67]\.[0-9]", match[1]) is not None)


def host_key(value):
    need(type(value) is str and re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", value) is not None)
    b64 = value.split(" ")[1]
    wire = base64.b64decode(b64, validate=True)
    need(len(wire) == 51 and wire.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20")
         and any(wire[19:]) and base64.b64encode(wire).decode("ascii") == b64)


def timestamp(value):
    need(type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value)
         is not None)
    return dt.datetime.fromisoformat(value[:-1] + "+00:00")


def render(artifact_raw, launch_raw, artifact_pin, launch_pin, now):
    artifact_pin, launch_pin = pin(artifact_pin), pin(launch_pin)
    need(artifact_pin != launch_pin and len(artifact_raw) <= LIMIT and len(launch_raw) <= LIMIT
         and digest(artifact_raw) == artifact_pin and digest(launch_raw) == launch_pin)
    a = exact(artifact_raw, ("schema", "status", *TIES, *PACKAGES, "deployment_authorized"))
    l = exact(launch_raw, ("schema", "artifact_receipt_sha256", *TIES, *PACKAGES, *IDENTITY, *TIMES))
    need(a["schema"] == ARTIFACT and a["status"] == "prepared_artifacts_verified"
         and a["deployment_authorized"] is False and l["schema"] == LAUNCH
         and l["artifact_receipt_sha256"] == artifact_pin)
    for key in TIES:
        need(l[key] == pin(a[key]))
    for key in PACKAGES:
        package_version(a[key], incus=key == "incus_version")
        need(l[key] == a[key])
    for key in ("instance_id", "target_id"):
        need(type(l[key]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", l[key]) is not None)
    host_key(l["ssh_host_key"])
    pin(l["machine_id_sha256"])
    boot = l["boot_id"]
    need(type(boot) is str and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot) is not None
         and boot != "00000000-0000-0000-0000-000000000000")
    issued, expires = map(timestamp, (l["issued_at"], l["expires_at"]))
    need(issued <= now < expires and expires - issued <= dt.timedelta(hours=24))
    host = encode({"schema": ISSUANCE, "artifact_receipt_sha256": artifact_pin,
                   "launch_review_sha256": launch_pin,
                   **{k: l[k] for k in (*TIES, *IDENTITY, *PACKAGES, *TIMES)}}, sorted_keys=True) + b"\n"
    baseline = encode({**{k: a[k] for k in TIES}, "host_provision_sha256": digest(host),
                       **{k: l[k] for k in ("machine_id_sha256", "boot_id", *PACKAGES, *TIMES)}})
    return {"deployment_authorized": False, "host_receipt": host.decode("ascii"),
            "host_provision_sha256": digest(host), "controller_baseline": baseline.decode("ascii"),
            "controller_baseline_sha256": digest(baseline)}


def issue(bundle, artifact_pin, launch_pin, clock=lambda: dt.datetime.now(dt.timezone.utc)):
    root = os.open(bundle, FLAGS | os.O_DIRECTORY)
    try:
        need(protected(os.fstat(root)))
        artifact = read(root, "artifact-receipt.json", pin(artifact_pin))
        launch = read(root, "launch-review.json", pin(launch_pin))
        return render(artifact, launch, artifact_pin, launch_pin, clock())
    finally:
        os.close(root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle")
    parser.add_argument("--artifact-receipt-sha256", required=True)
    parser.add_argument("--launch-review-sha256", required=True)
    args = parser.parse_args()
    try:
        output = issue(args.bundle, args.artifact_receipt_sha256, args.launch_review_sha256)
    except (ValueError, OSError, RecursionError):
        print("No issuance output: check the independent pins, scope, and review expiry.", file=sys.stderr)
        return 1
    print(encode(output, sorted_keys=True).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

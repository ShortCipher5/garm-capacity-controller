"""Check a commissioned prepared host image offline; never provision it."""
import argparse
import hashlib
import json
import os
import re
import stat
import sys

PROFILE = "garm-tier2-clean-bootstrap/v1"
INSPECTION = "garm-tier2-clean-bootstrap-inspection/v1"
RECEIPT = "garm-tier2-clean-bootstrap-receipt/v1"
RECIPE = "pristine-incus-bridge"
METADATA_MAX = 64 * 1024
IMAGE_MAX = 128 * 1024**3
VERS = re.compile(r"(?:[0-9]+:)?(?P<body>[0-9][a-zA-Z0-9.+~-]*)")
HASH = re.compile(r"[0-9a-f]{64}")


class Refused(ValueError):
    pass


def require(condition):
    if not condition:
        raise Refused("prepared clean baseline refused")


def digest(value):
    require(type(value) is str and HASH.fullmatch(value) and value != "0" * 64)
    return value


def obj(value, keys):
    require(type(value) is dict and set(value) == set(keys.split()))
    return value


def decode(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs))
        return result
    def reject(_):
        raise Refused("nonfinite JSON refused")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject)
    except (ValueError, RecursionError) as exc:
        raise Refused("invalid prepared metadata") from exc


def pin(blob, limit):
    obj(blob, "size sha256")
    require(type(blob["size"]) is int and 0 < blob["size"] <= limit)
    return blob["size"], digest(blob["sha256"])


def read(root, name, expected_hash, limit, expected_size=None, keep=False):
    fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
    with os.fdopen(fd, "rb", buffering=0) as file:
        before = os.fstat(fd)
        def identity(s):
            return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
                    s.st_nlink, s.st_size, s.st_ctime_ns, s.st_mtime_ns)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
                before.st_uid in (0, os.geteuid()) and before.st_mode & 0o022 == 0 and
                0 < before.st_size <= limit and
                (expected_size is None or before.st_size == expected_size))
        sha = hashlib.sha256()
        held = bytearray()
        remaining = before.st_size
        while remaining:
            data = file.read(min(remaining, 1024 * 1024))
            require(bool(data))
            remaining -= len(data)
            sha.update(data)
            if keep:
                held.extend(data)
        require(not file.read(1))
        after = os.fstat(fd)
        named = os.stat(name, dir_fd=root, follow_symlinks=False)
        require(identity(before) == identity(after) == identity(named) and sha.hexdigest() == expected_hash)
        return bytes(held)


def version(v):
    # A deliberately narrow Debian version subset for supported fresh images:
    # one optional numeric epoch, a digit-led upstream, and a nonempty
    # Debian revision if there is a final hyphen. No embedded colon.
    require(type(v) is str and 0 < len(v) <= 80)
    match = VERS.fullmatch(v)
    require(match is not None)
    body = match.group("body")
    require(not body.endswith("-"))
    return body


def verify(bundle, profile_sha256, image_sha256, recipe_sha256):
    profile_sha256, image_sha256, recipe_sha256 = map(digest, (profile_sha256, image_sha256, recipe_sha256))
    root = os.open(bundle, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        st = os.fstat(root)
        require(st.st_uid in (0, os.geteuid()) and st.st_mode & 0o022 == 0)
        profile = obj(decode(read(root, "profile.json", profile_sha256, METADATA_MAX, keep=True)),
                      "schema distribution codename architecture recipe image inspection incus_version dnsmasq_base_version")
        require(tuple(profile[key] for key in ("schema", "distribution", "codename", "architecture")) ==
                (PROFILE, "debian", "trixie", "amd64"))
        recipe = obj(profile["recipe"], "id sha256")
        require((recipe["id"], digest(recipe["sha256"])) == (RECIPE, recipe_sha256))
        incus, dnsmasq = profile["incus_version"], profile["dnsmasq_base_version"]
        require(re.match(r"^[67][.][0-9]", version(incus)))
        version(dnsmasq)
        image_size, image_pin = pin(profile["image"], IMAGE_MAX)
        require(image_sha256 == image_pin)
        inspection_size, inspection_pin = pin(profile["inspection"], METADATA_MAX)
        inspection = obj(decode(read(root, "inspection.json", inspection_pin, METADATA_MAX, inspection_size, True)),
                         "schema image_sha256 recipe_sha256 packages package_journal incus runner_plane")
        require((inspection["schema"], inspection["image_sha256"], inspection["recipe_sha256"]) ==
                (INSPECTION, image_sha256, recipe_sha256))
        packages = obj(inspection["packages"], "incus dnsmasq-base")
        for name, expected in (("incus", incus), ("dnsmasq-base", dnsmasq)):
            package = obj(packages[name], "version state provenance architecture")
            require(package == {"state": "installed", "provenance": "debian-archive", "architecture": "amd64", "version": expected})
        journal = obj(inspection["package_journal"], "updates triggers")
        daemon = obj(inspection["incus"], "configuration storage networks instances")
        plane = obj(inspection["runner_plane"], "monitoring enrollment placement")
        require(journal == {"updates": "empty", "triggers": "empty"})
        require(daemon == {"configuration": "pristine", "storage": "none", "networks": "none", "instances": "none"})
        require(plane == {"monitoring": "disabled", "enrollment": "none", "placement": "disabled"})
        read(root, "image.raw", image_sha256, IMAGE_MAX, image_size)
        return {"schema": RECEIPT, "status": "prepared_artifacts_verified", "profile_sha256": profile_sha256,
                "image_sha256": image_sha256, "inspection_sha256": inspection_pin, "recipe_sha256": recipe_sha256,
                "incus_version": incus, "dnsmasq_base_version": dnsmasq, "deployment_authorized": False}
    finally:
        os.close(root)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle")
    for arg in ("profile-sha256", "image-sha256", "recipe-sha256"):
        p.add_argument("--" + arg, required=True)
    args = p.parse_args()
    try:
        receipt = verify(args.bundle, args.profile_sha256, args.image_sha256, args.recipe_sha256)
    except (OSError, Refused):
        print("No prepared clean-baseline receipt: check independent pins and supplied artifacts.", file=sys.stderr)
        return 1
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

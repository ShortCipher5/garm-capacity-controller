"""Independently verify every archive against signed Debian release metadata."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

MAX_INDEX = 128 << 20
MAX_DEB = 256 << 20
CURRENT_KEYS = {
    "trixie": {"04B54C3CDCA79751B16BC6B5225629DF75B188BD", "41587F7DB8C774BCCF131416762F67A0B2C39DE4"},
    "trixie-security": {"5E04A1E3223A19A20706E20F9904613D4CCE68C6"},
}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def fields(text):
    rows = {}
    for line in text.splitlines():
        if line.startswith((" ", "\t")) or not line:
            continue
        key, sep, value = line.partition(":")
        if sep:
            check(key not in rows, "duplicate package field")
            rows[key] = value.strip()
    return rows


def exactly(dirpath, pattern):
    found = list(dirpath.glob(pattern))
    check(len(found) == 1 and found[0].is_file() and not found[0].is_symlink(),
          f"need one apt list matching {pattern}")
    return found[0]


def file_hash(path, maximum):
    size = path.stat().st_size
    check(0 < size <= maximum and not path.is_symlink(), f"unacceptable file {path.name}")
    with path.open("rb") as reader:
        return hashlib.file_digest(reader, "sha256").hexdigest(), size


def load_index(work, suite, release_paths, component, catalog):
    entry = f"{component}/binary-amd64/Packages"
    wanted = release_paths.get(entry)
    if wanted is None:
        check(component != "main", f"missing signed main index: {suite}")
        return
    stored = exactly(work / "lists", f"*_dists_{suite}_{component}_binary-amd64_Packages*")
    # apt may recode the index locally. Verify its exact decompressed bytes
    # against the signed Debian Release, not the local compressed wrapper.
    check(stored.stat().st_size < MAX_INDEX, "oversized Packages input")
    with subprocess.Popen(["/usr/lib/apt/apt-helper", "cat-file", str(stored)],
                          stdout=subprocess.PIPE) as task:
        data = task.stdout.read(MAX_INDEX + 1)
        if len(data) > MAX_INDEX:
            task.kill()
            raise ValueError("oversized decompressed Packages")
        check(task.wait(timeout=10) == 0, "unable to decode apt index")
    check((hashlib.sha256(data).hexdigest(), len(data)) == wanted,
          f"signed index hash/size mismatch for {suite}/{component}")
    (work / "provenance" / f"{suite}-{component}-Packages").write_bytes(data)
    for paragraph in data.decode("utf-8").split("\n\n"):
        package = fields(paragraph)
        if not package:
            continue
        identity = tuple(package[k] for k in ("Package", "Version", "Architecture"))
        digest = package["SHA256"]
        check(re.fullmatch(r"[0-9a-f]{64}", digest), "invalid signed package hash")
        value = (digest, int(package["Size"]))
        if identity in catalog:
            check(catalog[identity][0] == value, f"conflicting signed metadata: {identity}")
            catalog[identity][1].append([suite, component, package["Filename"]])
        else:
            catalog[identity] = (value, [[suite, component, package["Filename"]]])


def verify(work):
    catalog = {}
    for suite in ("trixie", "trixie-security"):
        signed = exactly(work / "lists", f"*_dists_{suite}_InRelease")
        shutil.copyfile(signed, work / "provenance" / f"{suite}.InRelease")
        result = subprocess.run(
            ["gpgv", "--status-fd", "2", "--keyring", str(work / f"keys/audit-{suite}.gpg"),
             "--output", "-", str(signed)], capture_output=True, text=True, timeout=25)
        if result.returncode:
            raise ValueError(f"Debian Release signature validation failed for {suite}: {result.stderr[-3000:]}")
        valid = [line.split() for line in result.stderr.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
        check(any(row[2] in CURRENT_KEYS[suite] or row[-1] in CURRENT_KEYS[suite] for row in valid),
              f"no signature from a current, suite-specific key: {suite}")
        release = result.stdout
        check(fields(release).get("Codename") == suite, "signed suite mismatch")
        check("SHA256:\n" in release, "missing signed SHA256 index")
        section = release.split("SHA256:\n", 1)[1]
        release_paths = {}
        for row in section.splitlines():
            if not row.startswith(" "):
                break
            match = re.fullmatch(r" +([a-f0-9]{64}) +([0-9]+) +(\S+)", row)
            check(match is not None and match[3] not in release_paths, "invalid Release SHA256 table")
            release_paths[match[3]] = (match[1], int(match[2]))
        for component in ("main", "contrib"):
            load_index(work, suite, release_paths, component, catalog)
    locked = {}
    fixture = {}
    for source, found in (("archive", locked), ("fixture", fixture)):
        for path in sorted((work / source).glob("*.deb")):
            pkg, version, arch = subprocess.check_output(
                ["dpkg-deb", "--showformat=${Package}\t${Version}\t${Architecture}\n", "-W", str(path)],
                text=True, timeout=15).strip().split("\t")
            key = (pkg, version, arch)
            check(arch in ("amd64", "all") and pkg not in found and key in catalog,
                  f"unexpected archive identity: {key}")
            digest = file_hash(path, MAX_DEB)
            check(digest == catalog[key][0], f"signed package hash/size mismatch: {pkg}")
            found[pkg] = {"version": version, "architecture": arch, "archive": path.name,
                           "sha256": digest[0], "bytes": digest[1], "signed_indexes": catalog[key][1]}
    expected = dict(line.split("=", 1) for line in (work / "provenance/requested.lock").read_text().splitlines())
    for pkg, version in expected.items():
        check(pkg in locked and locked[pkg]["version"] == version, f"missing pinned package: {pkg}")
    abi = "6.12.118+deb13-amd64"
    check(locked[f"linux-image-{abi}"]["version"] == locked[f"linux-headers-{abi}"]["version"],
          "kernel and header versions do not match the same ABI")
    check(locked["zfsutils-linux"]["version"] == locked["zfs-dkms"]["version"], "ZFS pair mismatch")
    check(len(locked) > len(expected), "missing dependency closure")
    output = {"kernel_abi": abi, "pinned": expected, "packages": locked, "installed": False}
    fixture_lock = work / "provenance/fixture.lock"
    if fixture_lock.exists():
        check(fixture_lock.read_text() == "busybox-static=1:1.37.0-6+b9\n", "unexpected fixture pin")
        check(set(fixture) == {"busybox-static"} and fixture["busybox-static"]["version"] == "1:1.37.0-6+b9"
              and "busybox-static" not in locked, "fixture package must be separate from installation closure")
        check({p.name for p in (work / "fixture").iterdir()} == {v["archive"] for v in fixture.values()},
              "unexpected fixture archive files")
        output["fixtures"] = fixture
    else:
        check(not fixture and not (work / "fixture").exists(), "unrequested fixture files")
    (work / "provenance/verified.lock.json").write_text(json.dumps(output, indent=2, sort_keys=True) + "\n")
    for keyring in (work / "keys").glob("*trixie*.gpg"):
        shutil.copyfile(keyring, work / "provenance" / keyring.name)
    print(f"PASS: {len(locked)} archives and exact ABI {abi} verified; no package installed or executed")


if __name__ == "__main__":
    check(os.getuid() != 0 and len(sys.argv) == 2, "unprivileged verification only")
    verify(Path(sys.argv[1]))

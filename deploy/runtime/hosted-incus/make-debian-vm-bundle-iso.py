"""Build a read-only ISO from the verified Debian package closure, for a same-job VM."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

def check(v, message):
    if not v:
        raise ValueError(message)

def main():
    check(len(sys.argv) == 1 and os.getuid() != 0, "unprivileged hosted check")
    check(os.getenv("GITHUB_ACTIONS") == "true"
          and os.getenv("RUNNER_ENVIRONMENT") == "github-hosted", "disposable runner only")
    root = Path(os.environ["RUNNER_TEMP"])
    bundle = root / "gcc-debian-vm-offline-bundle"
    output = root / "gcc-debian-vm-offline-bundle.iso"
    check(root.is_absolute() and root.is_dir() and not root.is_symlink(), "unexpected runner workspace")
    check(bundle.is_dir() and not bundle.is_symlink() and not os.path.lexists(output), "unexpected bundle/output")
    lock_path = bundle / "provenance/verified.lock.json"
    check(lock_path.is_file() and not lock_path.is_symlink(), "missing audit lock")
    lock = json.loads(lock_path.read_text())
    check(lock["kernel_abi"] == "6.12.118+deb13-amd64" and lock["installed"] is False, "unexpected ABI or custody")
    pkgs = bundle / "packages"
    check(pkgs.is_dir() and not pkgs.is_symlink(), "package directory not regular")
    authorized, lines = set(), []
    for entry in lock["packages"].values():
        name = entry["archive"]
        check(re.fullmatch(r"[a-zA-Z0-9_.%+~:-]+\.deb", name) and name not in authorized,
              "package name outside closed path")
        authorized.add(name)
        data = pkgs / name
        check(data.is_file() and not data.is_symlink() and data.stat().st_size == entry["bytes"], "archive replaced")
        with data.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        check(digest == entry["sha256"], "archive digest changed after signed verification")
        lines.append(f"{digest}  packages/{name}\n")
    check(authorized == {p.name for p in pkgs.iterdir()}, "unexpected files in the package set")
    names = {
        "trixie.InRelease", "trixie-security.InRelease", "trixie.gpg", "trixie-security.gpg",
        "audit-trixie.gpg", "audit-trixie-security.gpg", "trixie-main-Packages", "trixie-contrib-Packages",
        "trixie-security-main-Packages", "trixie-security-contrib-Packages", "verified.lock.json",
        "requested.lock", "apt-plan.txt", "baseline.sha256", "offline-apt-plan.txt",
    }
    tracked = {"trixie.InRelease", "trixie-security.InRelease", "trixie-main-Packages", "trixie-contrib-Packages",
               "trixie-security-main-Packages", "verified.lock.json", "requested.lock"}
    files = list((bundle / "provenance").iterdir())
    observed_names = {p.name for p in files}
    if {"baseline.sha256", "offline-apt-plan.txt"} & observed_names:
        check({"baseline.sha256", "offline-apt-plan.txt"} <= observed_names, "incomplete baseline audit evidence")
    check(tracked.issubset({p.name for p in files}) and all(
        p.name in names and p.is_file() and not p.is_symlink() for p in files), "unexpected audit file set")
    with (bundle / "SHA256SUMS").open("x") as f:
        f.writelines(sorted(lines))
    subprocess.run(["xorriso", "-as", "mkisofs", "-r", "-V", "GCC_DEBIAN_BUNDLE", "-o", str(output),
                    str(bundle)], check=True, timeout=45, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    check(output.is_file() and not output.is_symlink() and output.stat().st_size > 0, "missing ISO")
    output.chmod(0o400)
    print(f"Prepared read-only offline media for {len(authorized)} exact packages; no packages executed")

if __name__ == "__main__":
    main()

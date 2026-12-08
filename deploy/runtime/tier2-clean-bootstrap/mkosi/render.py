"""Render a fixed offline mkosi source profile; never invoke mkosi or apt."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "protected-guest"))
from debian_input_lock import MAX_LOCK_BYTES, decode_lock
from debian_suite_evidence import _date, _parse_packages, _stanzas

REQ = frozenset(("incus", "incus-base", "incus-client", "dnsmasq-base",
                 "linux-image-amd64", "systemd", "systemd-boot-efi", "systemd-ukify", "openssh-server"))
INDEX = "dists/trixie/main/binary-amd64/Packages"
RELEASE = "dists/trixie/InRelease"
MAX_REPO = 8 * 1024**3
MAX_TOOLCHAIN = 16 * 1024**3
MAX_META = 16 * 1024**2


def need(ok):
    if not ok:
        raise ValueError("unsafe or incomplete prepared builder input")


def digest(v):
    need(isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) and v != "0" * 64)
    return v


def state(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink, s.st_size, s.st_ctime_ns, s.st_mtime_ns)


def checked(bundle, name, expected, limit, callback=None):
    digest(expected)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=bundle)
    with os.fdopen(fd, "rb") as src:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid in (0, os.geteuid()) and
             before.st_mode & 0o022 == 0 and 0 < before.st_size <= limit)
        h = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            block = src.read(min(remaining, 1 << 20))
            need(bool(block))
            h.update(block)
            remaining -= len(block)
        need(not src.read(1) and h.hexdigest() == expected)
        src.seek(0)
        result = callback(src) if callback else None
        need(state(before) == state(os.fstat(fd)) ==
             state(os.stat(name, dir_fd=bundle, follow_symlinks=False)))
        return result


def verify_mirror(file, packages):
    expected = {p.filename: p for p in packages}
    dirs = {str(parent) for name in (*expected, INDEX, RELEASE) for parent in Path(name).parents if str(parent) != "."}
    need(len(expected) == len(packages))
    seen = set()
    found = {}
    # Deliberately uncompressed POSIX archive. This never extracts/mounts it.
    with tarfile.open(fileobj=file, mode="r:", ignore_zeros=False) as mirror:
        for member in mirror:
            name = member.name
            need(name not in seen and not member.pax_headers and not member.issparse() and
                 len(seen) < len(expected) + len(dirs) + 2)
            seen.add(name)
            if member.isdir():
                need(name in dirs and member.size == 0)
                continue
            need(member.isfile() and name in {*expected, INDEX, RELEASE})
            with mirror.extractfile(member) as contents:
                if name in expected:
                    p = expected[name]
                    need(member.size == p.payload.size)
                    h = hashlib.sha256()
                    for block in iter(lambda: contents.read(1 << 20), b""):
                        h.update(block)
                    need(h.hexdigest() == p.payload.sha256)
                else:
                    need(0 < member.size <= MAX_META)
                    found[name] = contents.read(member.size)
                    need(len(found[name]) == member.size)
        # tarfile stops at the first end block. Refuse a hidden second archive
        # or trailing payload even if other unpackers would process it.
        file.seek(mirror.offset)
        need(file.read(1024) == bytes(1024))
        for rest in iter(lambda: file.read(1 << 20), b""):
            need(not any(rest))
    need(set(expected) <= seen and set(found) == {INDEX, RELEASE})
    envelope = found[RELEASE]
    need(envelope.startswith(b"-----BEGIN PGP SIGNED MESSAGE-----\n") and
         b"\n-----BEGIN PGP SIGNATURE-----\n" in envelope and
         envelope.rstrip().endswith(b"-----END PGP SIGNATURE-----"))
    header, sep, content = envelope.partition(b"\n\n")
    release = content.split(b"\n-----BEGIN PGP SIGNATURE-----\n", 1)[0]
    needle = hashlib.sha256(found[INDEX]).hexdigest().encode()
    required = {b"codename", b"date", b"valid-until", b"sha256"}
    stanzas = list(_stanzas(release + b"\n", required, folded={b"sha256"}))
    need(sep and b"Hash: SHA256" in header.splitlines() and len(stanzas) == 1)
    fields = stanzas[0]
    need(set(fields) == required and fields[b"codename"] == b"trixie" and
         _date(fields[b"date"]) < _date(fields[b"valid-until"]))
    # Only an entry physically inside the parsed SHA256 continuation belongs
    # to that field; unrelated stanza continuations cannot vouch for bytes.
    exact = [parts for line in fields[b"sha256"] if (parts := line.split()) and
             parts[-1] == b"main/binary-amd64/Packages"]
    need(exact == [[needle, str(len(found[INDEX])).encode(), b"main/binary-amd64/Packages"]])
    # Checking structure and every authored row is not a signature check.
    # APT in the separately commissioned builder must verify the signature
    # against the exclusive expected mirror key and authenticate this index.
    rows = _parse_packages(found[INDEX])
    need(len(rows) == len(packages) and {row.filename for row in rows} == set(expected))
    for row in rows:
        p = expected[row.filename]
        need((row.name, row.version, row.architecture, row.payload) ==
             (p.name, p.version, p.architecture, p.payload))


def render(bundle, lock_pin, builder_pin, repo_pin, keyring_pin):
    root = os.open(bundle, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(root)
        need(st.st_uid in (0, os.geteuid()) and st.st_mode & 0o022 == 0)
        lock = checked(root, "debian-input-lock.json", lock_pin, MAX_LOCK_BYTES,
                       lambda f: decode_lock(f.read(MAX_LOCK_BYTES + 1)))
        p = {entry.name: entry for entry in lock.packages}
        need(REQ <= set(p) and not {"dnsmasq-base-lua", "zfs-dkms", "zfsutils-linux"} & set(p))
        need(all(p[name].architecture == "amd64" for name in ("incus", "incus-base", "incus-client", "dnsmasq-base")))
        need(p["incus"].version == p["incus-base"].version == p["incus-client"].version and
             re.match(r"^6[.]0[.][0-9]", p["incus"].version.split(":")[-1]))
        need(all(not x.version.endswith("-") and len(x.version) <= 80 for x in lock.packages))
        checked(root, "mirror.tar", repo_pin, MAX_REPO, lambda f: verify_mirror(f, lock.packages))
        checked(root, "builder.tar", builder_pin, MAX_TOOLCHAIN)
        checked(root, "mirror-keyring.gpg", keyring_pin, 2 << 20)
        seed = lock_pin[:8] + "-" + lock_pin[8:12] + "-8" + lock_pin[13:16] + "-a" + lock_pin[17:20] + "-" + lock_pin[20:32]
        versions = ",".join(f"{x.name}={x.version}" for x in lock.packages)
        return f"""# Fixed artifact profile only. See README before any build.
# lock={lock_pin}
# builder={builder_pin}
# mirror={repo_pin}
# mirror-keyring={keyring_pin}
[Distribution]
Distribution=debian
Release=trixie
Architecture=x86-64
LocalMirror=file:///run/garm-clean-build/mirror
Mirror=file:///run/garm-clean-build/mirror
RepositoryKeyCheck=yes

[Output]
Format=disk
Output=image
Seed={seed}

[Content]
SourceDateEpoch={int(lock.snapshot.timestamp())}
Bootable=yes
Bootloader=uki
BiosBootloader=none
SecureBoot=no
WithRecommends=no
CleanPackageMetadata=no
Packages={versions}
RemoveFiles=/etc/machine-id,/var/lib/dbus/machine-id,/var/lib/systemd/random-seed,/etc/ssh/ssh_host_*,/root/.ssh/authorized_keys,/var/lib/incus/server.crt,/var/lib/incus/server.key,/etc/apt/sources.list,/etc/apt/sources.list.d/*
[Build]
WithNetwork=no
"""
    finally:
        os.close(root)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("bundle")
    for role in ("lock", "builder", "repo", "keyring"):
        cli.add_argument("--" + role + "-sha256", required=True)
    a = cli.parse_args()
    try:
        out = render(a.bundle, a.lock_sha256, a.builder_sha256, a.repo_sha256, a.keyring_sha256)
    except (OSError, ValueError, tarfile.TarError):
        print("No mkosi profile: exact reviewed build inputs unavailable.", file=sys.stderr)
        return 1
    sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

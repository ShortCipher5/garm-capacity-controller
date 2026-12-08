"""Protected offline mkosi build launcher with signed mirror verification."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE.parents[1] / "protected-guest"))

import render as mkosi_render
from debian_sqv_verifier import _bounded_transport, _sqv_arguments
from debian_suite_evidence import MAX_INRELEASE, SignatureWindow, _date, _parse_packages, _stanzas

PROFILE_V1 = "debian-trixie-amd64-clean-uefi/v1"
PROFILE_V2 = "debian-trixie-amd64-clean-uefi-fixed-helper/v2"
ATTESTATION_SCHEMA = "garm-tier2-clean-bootstrap-build-attestation/v1"
HELPER_DEST = "usr/local/libexec/garm-prepared-configured-v1"
HELPER_MANIFEST_PATH = _HERE.parents[1] / "tier2-prepared-diagnostic-helper" / "manifest-v2.json"
IMAGE_MAX = 128 * 1024**3
SQV_MAX = 64 << 20
HELPER_MAX = 1 << 20
FINGERPRINT_RE = re.compile(r"[0-9A-F]{40}")
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK

REQUIRED_APT_CONF = (
    'Dir::Etc "/etc/apt";\n'
    'Dir::Etc::sourcelist "/etc/apt/sources.list.d/mkosi.sources";\n'
    'Dir::Etc::sourceparts "-";\n'
    'Dir::Etc::trusted "/dev/null";\n'
    'Dir::Etc::trustedparts "-";\n'
    'Acquire::AllowInsecureRepositories "false";\n'
    'Acquire::AllowDowngradeToInsecureRepositories "false";\n'
    'Acquire::Check-Valid-Until "true";\n'
    'Acquire::Languages "none";\n'
    'APT::Get::AllowUnauthenticated "false";\n'
)

REQUIRED_MKOSI_SOURCES = (
    "Types: deb\n"
    "URIs: file:///run/garm-clean-build/mirror\n"
    "Suites: trixie\n"
    "Components: main\n"
    "Architectures: amd64\n"
    "Signed-By: /run/garm-clean-build/mirror-keyring.gpg\n"
    "Check-Valid-Until: yes\n"
)


class LaunchRefused(ValueError):
    pass


def need(ok, reason="protected clean build refused"):
    if not ok:
        raise LaunchRefused(reason)


def _sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def _utc_second(value):
    need(type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value) is not None,
         "timestamp must be whole-second UTC RFC3339")
    return dt.datetime.fromisoformat(value[:-1] + "+00:00")


def _fingerprints(values):
    need(isinstance(values, (list, tuple)) and 1 <= len(values) <= 16, "signer fingerprints required")
    cleaned = []
    for fp in values:
        need(type(fp) is str and FINGERPRINT_RE.fullmatch(fp) is not None and fp != "0" * 40,
             "invalid OpenPGP signer fingerprint")
        cleaned.append(fp)
    ordered = tuple(sorted(set(cleaned)))
    need(len(ordered) == len(cleaned), "duplicate OpenPGP signer fingerprint")
    return ordered


def _protected_dir(path):
    fd = os.open(path, FLAGS | os.O_DIRECTORY)
    try:
        st = os.fstat(fd)
        need(st.st_uid in (0, os.geteuid()) and st.st_mode & 0o022 == 0, "unprotected directory")
    finally:
        os.close(fd)


def _read_pinned_regular(path, expected_sha256, limit):
    mkosi_render.digest(expected_sha256)
    fd = os.open(path, FLAGS)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
             before.st_uid in (0, os.geteuid()) and before.st_mode & 0o022 == 0 and
             0 < before.st_size <= limit, "unsafe pinned regular file")
        chunks = bytearray()
        while len(chunks) < before.st_size:
            block = os.pread(fd, min(before.st_size - len(chunks), 1 << 20), len(chunks))
            need(bool(block), "short read on pinned file")
            chunks.extend(block)
        need(not os.pread(fd, 1, before.st_size), "file grew during pinned read")
        raw = bytes(chunks)
        need(_sha256(raw) == expected_sha256, "pinned file digest mismatch")
        after = os.fstat(fd)
        named = os.stat(path, follow_symlinks=False)
        need(mkosi_render.state(before) == mkosi_render.state(after) == mkosi_render.state(named),
             "pinned file changed during read")
        return raw
    finally:
        os.close(fd)


def _extract_mirror_metadata(bundle_fd, repo_pin):
    """Read InRelease and Packages bytes from the already-pinned mirror.tar."""
    result = {}

    def _read(fileobj):
        with tarfile.open(fileobj=fileobj, mode="r:", ignore_zeros=False) as mirror:
            for member in mirror:
                if member.isfile() and member.name in (mkosi_render.RELEASE, mkosi_render.INDEX):
                    need(0 < member.size <= mkosi_render.MAX_META, "invalid mirror metadata size")
                    with mirror.extractfile(member) as src:
                        raw = src.read(member.size + 1)
                    need(len(raw) == member.size, "truncated mirror metadata")
                    result[member.name] = raw

    mkosi_render.checked(bundle_fd, "mirror.tar", repo_pin, mkosi_render.MAX_REPO, _read)
    need(set(result) == {mkosi_render.RELEASE, mkosi_render.INDEX}, "missing InRelease or Packages")
    return result[mkosi_render.RELEASE], result[mkosi_render.INDEX]


def _verify_inrelease_with_sqv(inrelease, keyring, *, window, policy_as_of, signers, sqv_binary, sqv_sha256):
    """Verify mirror InRelease signature with an independently pinned sqv executable."""
    need(0 < len(inrelease) <= MAX_INRELEASE, "InRelease size out of bounds")
    need(os.path.isabs(sqv_binary) and os.path.normpath(sqv_binary) == sqv_binary, "sqv binary path must be absolute")
    _read_pinned_regular(sqv_binary, sqv_sha256, SQV_MAX)

    def _memfd(name, data):
        fd = os.memfd_create(name, os.MFD_CLOEXEC)
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                need(n > 0, "failed writing verifier memfd")
                written += n
            os.lseek(fd, 0, os.SEEK_SET)
            return fd
        except Exception:
            os.close(fd)
            raise

    keyring_fd = _memfd("mirror-keyring", keyring)
    release_fd = _memfd("mirror-inrelease", inrelease)
    try:
        cleartext, observed_signers = _bounded_transport(
            lambda out_fd: (
                sqv_binary,
                *_sqv_arguments(
                    window,
                    policy_as_of,
                    len(signers),
                    keyring_fd=keyring_fd,
                    release_fd=release_fd,
                    cleartext_fd=out_fd,
                ),
            ),
            inherited_fds=(keyring_fd, release_fd),
            cwd="/",
            environment={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
            seconds=20,
        )
    finally:
        os.close(keyring_fd)
        os.close(release_fd)
    return cleartext, observed_signers


def verify_signed_mirror_metadata(inrelease, packages_raw, keyring, *, window, policy_as_of,
                                  signers, verify_signature):
    """Authenticate InRelease cleartext and cross-check Packages digest and expiry."""
    need(type(window) is SignatureWindow, "invalid SignatureWindow")
    expected_signers = _fingerprints(signers)
    cleartext, observed = verify_signature(
        inrelease, keyring, window=window, policy_as_of=policy_as_of, signers=expected_signers,
    )
    need(type(cleartext) is bytes and 0 < len(cleartext) <= MAX_INRELEASE, "invalid verified cleartext")
    need(tuple(observed) == expected_signers, "unexpected mirror signer fingerprints")
    required = {b"codename", b"date", b"valid-until", b"sha256"}
    stanzas = list(_stanzas(cleartext + (b"" if cleartext.endswith(b"\n") else b"\n"), required, folded={b"sha256"}))
    need(len(stanzas) == 1, "verified InRelease must have one stanza")
    fields = stanzas[0]
    need(set(fields) == required and fields[b"codename"] == b"trixie", "verified InRelease codename mismatch")
    published = _date(fields[b"date"])
    valid_until = _date(fields[b"valid-until"])
    need(published < valid_until and window.reference_time < valid_until, "verified InRelease expired or invalid dates")
    pkg_sha = _sha256(packages_raw).encode("ascii")
    exact = [parts for line in fields[b"sha256"] if (parts := line.split()) and
             parts[-1] == b"main/binary-amd64/Packages"]
    need(exact == [[pkg_sha, str(len(packages_raw)).encode("ascii"), b"main/binary-amd64/Packages"]],
         "verified InRelease Packages digest mismatch")
    rows = _parse_packages(packages_raw)
    need(len(rows) > 0, "empty Packages index")
    return cleartext


def _load_v2_helper(helper_file, helper_sha256, helper_manifest_sha256):
    """Verify the optional fixed-helper artifact against the checked-in canonical manifest."""
    mkosi_render.digest(helper_sha256)
    mkosi_render.digest(helper_manifest_sha256)
    manifest_raw = _read_pinned_regular(str(HELPER_MANIFEST_PATH), helper_manifest_sha256, 65536)
    manifest = json.loads(manifest_raw.decode("ascii"))
    art = manifest.get("artifact", {})
    need(manifest.get("schema") == "garm-tier2-prepared-diagnostic-helper-manifest/v2" and
         manifest.get("version") == 2 and
         art.get("path") == "/" + HELPER_DEST and art.get("mode") == "0500" and
         art.get("uid") == 0 and art.get("gid") == 0 and art.get("setuid") is False and
         art.get("sha256") == helper_sha256, "fixed-helper manifest pin mismatch")
    helper_raw = _read_pinned_regular(helper_file, helper_sha256, HELPER_MAX)
    need(len(helper_raw) == art.get("size"), "fixed-helper byte size mismatch")
    return helper_raw


def _extract_verified_mirror_readonly(bundle_fd, repo_pin, dest_mirror):
    """Unpack the already-validated mirror.tar into a private read-only staging tree."""
    def _unpack(fileobj):
        with tarfile.open(fileobj=fileobj, mode="r:", ignore_zeros=False) as mirror:
            for member in mirror:
                parts = Path(member.name).parts
                need(bool(parts) and not Path(member.name).is_absolute() and ".." not in parts and "." not in parts,
                     "unsafe mirror member path")
                target = dest_mirror / member.name
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    need(member.isfile(), "non-file member in mirror")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with mirror.extractfile(member) as src:
                        data = src.read()
                    need(len(data) == member.size, "short mirror extract")
                    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o444)
                    try:
                        os.write(fd, data)
                    finally:
                        os.close(fd)

    mkosi_render.checked(bundle_fd, "mirror.tar", repo_pin, mkosi_render.MAX_REPO, _unpack)


def _stage_build_workspace(stage_root, mkosi_conf, bundle_fd, repo_pin, keyring_raw, *, helper_raw=None):
    """Assemble the clean isolated mkosi workspace and assert exclusive APT trust."""
    build_dir = stage_root / "build"
    mirror_root = stage_root / "run-garm-clean-build"
    mirror_dir = mirror_root / "mirror"
    out_dir = stage_root / "output"
    for directory in (build_dir, mirror_dir, out_dir):
        directory.mkdir(mode=0o700, parents=True, exist_ok=False)

    repart_src = _HERE / "mkosi.repart"
    sandbox_src = _HERE / "mkosi.sandbox"
    apt_conf = (sandbox_src / "etc" / "apt.conf").read_text(encoding="ascii")
    sources = (sandbox_src / "etc" / "apt" / "sources.list.d" / "mkosi.sources").read_text(encoding="ascii")
    need(apt_conf == REQUIRED_APT_CONF, "checked-in sandbox apt.conf drifted")
    need(sources == REQUIRED_MKOSI_SOURCES, "checked-in sandbox mkosi.sources drifted")
    need("WithNetwork=no\n" in mkosi_conf and "RepositoryKeyCheck=yes\n" in mkosi_conf,
         "rendered mkosi.conf missing network/key isolation")

    shutil.copytree(repart_src, build_dir / "mkosi.repart", symlinks=False)
    shutil.copytree(sandbox_src, build_dir / "mkosi.sandbox", symlinks=False)

    effective_conf = mkosi_conf
    if helper_raw is not None:
        extra_root = build_dir / "mkosi.extra"
        dest = extra_root / HELPER_DEST
        dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o500)
        try:
            os.write(fd, helper_raw)
        finally:
            os.close(fd)
        effective_conf = effective_conf + "ExtraTrees=mkosi.extra\n"

    conf_bytes = effective_conf.encode("ascii")
    fd = os.open(build_dir / "mkosi.conf", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
    try:
        os.write(fd, conf_bytes)
    finally:
        os.close(fd)

    _extract_verified_mirror_readonly(bundle_fd, repo_pin, mirror_dir)
    key_fd = os.open(mirror_root / "mirror-keyring.gpg",
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o444)
    try:
        os.write(key_fd, keyring_raw)
    finally:
        os.close(key_fd)

    return build_dir, mirror_root, out_dir, _sha256(conf_bytes)


def _stage_verified_builder_archive(bundle_fd, builder_pin, stage_root):
    """Copy the pinned builder.tar into a private mode-0400 staged file and re-verify its digest."""
    staged = stage_root / "builder.tar"

    def _copy(fileobj):
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
        h = hashlib.sha256()
        try:
            os.fchmod(fd, 0o400)
            while True:
                block = fileobj.read(1 << 20)
                if not block:
                    break
                h.update(block)
                view = memoryview(block)
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    need(n > 0, "short write staging builder.tar")
                    written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        need(h.hexdigest() == builder_pin, "staged builder.tar digest mismatch")

    mkosi_render.checked(bundle_fd, "builder.tar", builder_pin, mkosi_render.MAX_TOOLCHAIN, _copy)
    return staged


def _extract_builder_tar_safely(tf, builder_root):
    """Safely unpack verified builder.tar members inside builder_root without path escapes."""
    root_resolved = builder_root.resolve()
    for member in tf:
        raw_name = member.name.lstrip("./") if member.name.startswith("./") else member.name
        if not raw_name or raw_name == ".":
            continue
        parts = Path(raw_name).parts
        need(bool(parts) and not Path(raw_name).is_absolute() and ".." not in parts and "." not in parts,
             "unsafe builder.tar member path")
        dest = builder_root / raw_name
        need(dest.parent.resolve() == root_resolved or root_resolved in dest.parent.resolve().parents,
             "builder.tar member escapes staging root")
        if member.isdir():
            dest.mkdir(parents=True, exist_ok=True)
            os.chmod(dest, member.mode & 0o755)
        elif member.isfile():
            dest.parent.mkdir(parents=True, exist_ok=True)
            with tf.extractfile(member) as member_src:
                data = member_src.read()
            need(len(data) == member.size, "truncated builder.tar file member")
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         member.mode & 0o755)
            try:
                view = memoryview(data)
                written = 0
                while written < len(view):
                    n = os.write(fd, view[written:])
                    need(n > 0, "short write extracting builder.tar")
                    written += n
            finally:
                os.close(fd)
        elif member.issym():
            need(member.linkname and not Path(member.linkname).is_absolute(),
                 "absolute symlink in builder.tar refused")
            target = (dest.parent / member.linkname).resolve()
            need(target == root_resolved or root_resolved in target.parents,
                 "escaping symlink in builder.tar refused")
            dest.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(member.linkname, dest)
        elif member.islnk():
            link_parts = Path(member.linkname).parts
            need(bool(link_parts) and not Path(member.linkname).is_absolute() and ".." not in link_parts,
                 "unsafe hardlink in builder.tar refused")
            target = (builder_root / member.linkname).resolve()
            need(root_resolved in target.parents and target.is_file(),
                 "escaping hardlink in builder.tar refused")
            dest.parent.mkdir(parents=True, exist_ok=True)
            os.link(target, dest)
        else:
            raise LaunchRefused("unsupported special member in builder.tar")


def _default_builder_runner(*, build_dir, mirror_root, output_dir, builder_tar, builder_pin,
                            timeout_seconds, bwrap_binary="/usr/bin/bwrap"):
    """Isolated builder launcher contract.

    Consumes only the exact verified bytes of the privately staged builder.tar
    from one open file descriptor re-checked against builder_pin before
    extraction. Never invokes ambient mkosi or host APT caches.
    """
    mkosi_render.digest(builder_pin)
    need(os.path.isabs(bwrap_binary) and os.path.normpath(bwrap_binary) == bwrap_binary,
         "isolated builder launcher path must be absolute")
    bwrap_fd = os.open(bwrap_binary, FLAGS)
    try:
        bst = os.fstat(bwrap_fd)
        need(stat.S_ISREG(bst.st_mode) and bst.st_uid in (0, os.geteuid()) and bst.st_mode & 0o022 == 0,
             "isolated builder launcher (/usr/bin/bwrap) unavailable or unprotected")
    finally:
        os.close(bwrap_fd)

    builder_root = output_dir.parent / "builder-root"
    builder_root.mkdir(mode=0o700, exist_ok=False)

    tar_fd = os.open(builder_tar, FLAGS)
    with os.fdopen(tar_fd, "rb") as src:
        before = os.fstat(tar_fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
             before.st_uid in (0, os.geteuid()) and before.st_mode & 0o077 == 0 and
             0 < before.st_size <= mkosi_render.MAX_TOOLCHAIN,
             "staged builder.tar is unsafe or unprotected")
        h = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            block = src.read(min(remaining, 1 << 20))
            need(bool(block), "short read verifying staged builder.tar")
            h.update(block)
            remaining -= len(block)
        need(not src.read(1) and h.hexdigest() == builder_pin,
             "staged builder.tar digest mismatch before extraction")
        mid = os.fstat(tar_fd)
        named = os.stat(builder_tar, follow_symlinks=False)
        need(mkosi_render.state(before) == mkosi_render.state(mid) == mkosi_render.state(named),
             "staged builder.tar changed before extraction")
        src.seek(0)
        with tarfile.open(fileobj=src, mode="r:", ignore_zeros=False) as tf:
            _extract_builder_tar_safely(tf, builder_root)
        after = os.fstat(tar_fd)
        need(mkosi_render.state(before) == mkosi_render.state(after),
             "staged builder.tar changed during extraction")

    cmd = [
        bwrap_binary,
        "--unshare-all",
        "--die-with-parent",
        "--clearenv",
        "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin",
        "--setenv", "LANG", "C",
        "--setenv", "LC_ALL", "C",
        "--setenv", "HOME", "/tmp",
        "--ro-bind", str(builder_root), "/",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--ro-bind", str(build_dir), "/work/build",
        "--ro-bind", str(mirror_root), "/run/garm-clean-build",
        "--bind", str(output_dir), "/work/output",
        "--chdir", "/work/build",
        "/usr/bin/mkosi", "--directory=/work/build", "--output-directory=/work/output", "build",
    ]
    res = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         timeout=timeout_seconds, check=False)
    need(res.returncode == 0, "isolated mkosi build failed")
    return output_dir / "image.raw"


def _write_exclusive(dest_dir, name, raw, mode=0o600):
    fd = os.open(dest_dir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        view = memoryview(raw)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            need(n > 0, "short write")
            written += n
        os.fsync(fd)
    finally:
        os.close(fd)


def launch_build(bundle, output_dir, *, lock_pin, builder_pin, repo_pin, keyring_pin,
                 signers, window, policy_as_of, profile=PROFILE_V1,
                 sqv_binary="/usr/bin/sqv", sqv_sha256=None,
                 helper_file=None, helper_sha256=None, helper_manifest_sha256=None,
                 verify_signature=None, run_builder=None, timeout_seconds=1800,
                 bwrap_binary="/usr/bin/bwrap"):
    """Verify signed inputs, stage an isolated workspace, run the pinned builder, and emit attestation."""
    need(profile in (PROFILE_V1, PROFILE_V2), "unsupported clean-image profile")
    for p in (lock_pin, builder_pin, repo_pin, keyring_pin):
        mkosi_render.digest(p)
    need(len({lock_pin, builder_pin, repo_pin, keyring_pin}) == 4, "input pins must be distinct")
    expected_signers = _fingerprints(signers)
    need(type(window) is SignatureWindow and window.not_before <= window.not_after <= window.reference_time,
         "invalid signature verification window")
    need(type(policy_as_of) is dt.datetime and policy_as_of.utcoffset() == dt.timedelta(0) and
         policy_as_of.microsecond == 0, "policy_as_of must be whole-second UTC")
    need(type(timeout_seconds) is int and 1 <= timeout_seconds <= 7200, "invalid build timeout")

    helper_raw = None
    if profile == PROFILE_V2:
        need(helper_file and helper_sha256 and helper_manifest_sha256,
             "v2 profile requires explicit pinned fixed-helper artifact and manifest")
        helper_raw = _load_v2_helper(helper_file, helper_sha256, helper_manifest_sha256)
    else:
        need(helper_file is None and helper_sha256 is None and helper_manifest_sha256 is None,
             "pristine v1 profile refuses fixed-helper inputs")

    _protected_dir(bundle)
    out_path = Path(output_dir)
    _protected_dir(str(out_path))
    need(not (out_path / "image.raw").exists() and not (out_path / "build-attestation.json").exists(),
         "output directory already contains build artifacts")

    # 1. Reuse render.py for full structural, lock, mirror-row and four-pin verification.
    mkosi_conf = mkosi_render.render(bundle, lock_pin, builder_pin, repo_pin, keyring_pin)

    root = os.open(bundle, FLAGS | os.O_DIRECTORY)
    try:
        inrelease, packages_raw = _extract_mirror_metadata(root, repo_pin)
        keyring_raw = mkosi_render.checked(root, "mirror-keyring.gpg", keyring_pin, 2 << 20, lambda f: f.read())

        # 2. Authenticate InRelease signature via pinned sqv (or injected verifier in fixtures).
        if verify_signature is None:
            need(sqv_sha256 is not None, "sqv_sha256 pin required for live OpenPGP verification")
            verifier = lambda rel, key, *, window, policy_as_of, signers: _verify_inrelease_with_sqv(
                rel, key, window=window, policy_as_of=policy_as_of, signers=signers,
                sqv_binary=sqv_binary, sqv_sha256=sqv_sha256,
            )
        else:
            verifier = verify_signature

        verify_signed_mirror_metadata(
            inrelease, packages_raw, keyring_raw,
            window=window, policy_as_of=policy_as_of, signers=expected_signers,
            verify_signature=verifier,
        )

        # 3. Stage isolated build workspace and invoke pinned builder.
        with tempfile.TemporaryDirectory(prefix="garm-clean-mkosi-") as tmp:
            os.chmod(tmp, 0o700)
            stage_root = Path(tmp)
            build_dir, mirror_root, staged_out, conf_sha = _stage_build_workspace(
                stage_root, mkosi_conf, root, repo_pin, keyring_raw, helper_raw=helper_raw,
            )
            staged_builder = _stage_verified_builder_archive(root, builder_pin, stage_root)
            if run_builder is None:
                produced = Path(_default_builder_runner(
                    build_dir=build_dir,
                    mirror_root=mirror_root,
                    output_dir=staged_out,
                    builder_tar=staged_builder,
                    builder_pin=builder_pin,
                    timeout_seconds=timeout_seconds,
                    bwrap_binary=bwrap_binary,
                ))
            else:
                produced = Path(run_builder(
                    build_dir=build_dir,
                    mirror_root=mirror_root,
                    output_dir=staged_out,
                    builder_tar=staged_builder,
                    timeout_seconds=timeout_seconds,
                ))
            need(produced.is_absolute() and produced.parent == staged_out and produced.name == "image.raw",
                 "builder must emit image.raw in staged output directory")
            fd = os.open(produced, FLAGS)
            try:
                before = os.fstat(fd)
                need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
                     0 < before.st_size <= IMAGE_MAX, "invalid built image.raw")
                image_sha = hashlib.sha256()
                dest_fd = os.open(out_path / "image.raw",
                                  os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                try:
                    remaining = before.st_size
                    offset = 0
                    while remaining:
                        block = os.pread(fd, min(remaining, 1 << 20), offset)
                        need(bool(block), "short read copying built image")
                        image_sha.update(block)
                        written = 0
                        while written < len(block):
                            n = os.write(dest_fd, block[written:])
                            need(n > 0, "short write copying built image")
                            written += n
                        offset += len(block)
                        remaining -= len(block)
                    need(not os.pread(fd, 1, offset), "built image grew during copy")
                    os.fsync(dest_fd)
                finally:
                    os.close(dest_fd)
                after = os.fstat(fd)
                need(mkosi_render.state(before) == mkosi_render.state(after), "built image drifted during copy")
                image_digest = image_sha.hexdigest()
                image_size = before.st_size
            finally:
                os.close(fd)
    finally:
        os.close(root)

    attestation = {
        "schema": ATTESTATION_SCHEMA,
        "profile": profile,
        "lock_sha256": lock_pin,
        "builder_sha256": builder_pin,
        "mirror_sha256": repo_pin,
        "keyring_sha256": keyring_pin,
        "mirror_signer_fingerprints": list(expected_signers),
        "inrelease_sha256": _sha256(inrelease),
        "packages_index_sha256": _sha256(packages_raw),
        "mkosi_conf_sha256": conf_sha,
        "image_sha256": image_digest,
        "image_size": image_size,
        "deployment_authorized": False,
    }
    if profile == PROFILE_V2:
        attestation["helper_sha256"] = helper_sha256
        attestation["helper_manifest_sha256"] = helper_manifest_sha256

    encoded = (json.dumps(attestation, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                          allow_nan=False) + "\n").encode("ascii")
    _write_exclusive(out_path, "build-attestation.json", encoded, mode=0o600)
    return {
        "attestation": attestation,
        "build_attestation_sha256": _sha256(encoded),
        "image_sha256": image_digest,
        "image_size": image_size,
        "deployment_authorized": False,
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("bundle")
    cli.add_argument("--output-dir", required=True)
    cli.add_argument("--lock-sha256", required=True)
    cli.add_argument("--builder-sha256", required=True)
    cli.add_argument("--repo-sha256", required=True)
    cli.add_argument("--keyring-sha256", required=True)
    cli.add_argument("--mirror-signer-fingerprint", action="append", required=True)
    cli.add_argument("--reference-time", required=True)
    cli.add_argument("--not-before", required=True)
    cli.add_argument("--not-after", required=True)
    cli.add_argument("--policy-as-of", required=True)
    cli.add_argument("--sqv-binary", default="/usr/bin/sqv")
    cli.add_argument("--sqv-sha256", required=True)
    cli.add_argument("--profile", default=PROFILE_V1, choices=(PROFILE_V1, PROFILE_V2))
    cli.add_argument("--helper-file")
    cli.add_argument("--helper-sha256")
    cli.add_argument("--helper-manifest-sha256")
    a = cli.parse_args()
    try:
        window = SignatureWindow(
            reference_time=_utc_second(a.reference_time),
            not_before=_utc_second(a.not_before),
            not_after=_utc_second(a.not_after),
        )
        result = launch_build(
            a.bundle,
            a.output_dir,
            lock_pin=a.lock_sha256,
            builder_pin=a.builder_sha256,
            repo_pin=a.repo_sha256,
            keyring_pin=a.keyring_sha256,
            signers=a.mirror_signer_fingerprint,
            window=window,
            policy_as_of=_utc_second(a.policy_as_of),
            profile=a.profile,
            sqv_binary=a.sqv_binary,
            sqv_sha256=a.sqv_sha256,
            helper_file=a.helper_file,
            helper_sha256=a.helper_sha256,
            helper_manifest_sha256=a.helper_manifest_sha256,
        )
    except (OSError, ValueError, tarfile.TarError):
        print("No clean build output: verify independent pins, mirror signature, and profile.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

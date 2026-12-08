"""Compile a private, offline argv/descriptor plan. This module cannot launch.

The exact candidate constants identify the measured artifacts, not trusted
execution evidence or a qualification decision. A future supervisor must hold,
authenticate and verify the helper, root archive, and all underlying input
objects before handing off descriptors. Integers alone prove no FD custody.
"""
from dataclasses import dataclass
from datetime import datetime, timezone

BWRAP = "/usr/bin/bwrap"
BWRAP_SHA256 = "573236e5328ac2ebb08f59ae3a9805b4f8d12bdef14be8af4450d5463294985f"
ROOTFS_SHA256 = "1e50307a8cb930d2a55c5802e467ff5f2ec2ed4ea22b6e487a2187925fafb2ca"
MANIFEST_SHA256 = "bb48763e4b2235e75df3056a86be3d0640529c6f20da36969486ecf408b7f3e4"
PLATFORM = "linux/amd64"

# The exact #630 USTAR inventory. Never take host or sandbox pathnames from
# caller data; these literals specify which reviewed staged files are usable.
_FILES = (
    ("bin/sqv", "0555"),
    ("lib/ld-linux-x86-64.so.2", "0555"),
    ("lib/libc.so.6", "0444"),
    ("lib/libgcc_s.so.1", "0444"),
    ("lib/libgmp.so.10.5.0", "0444"),
    ("lib/libhogweed.so.6.10", "0444"),
    ("lib/libnettle.so.8.10", "0444"),
)
_ALIASES = (
    ("libgmp.so.10.5.0", "/lib/libgmp.so.10"),
    ("libhogweed.so.6.10", "/lib/libhogweed.so.6"),
    ("libnettle.so.8.10", "/lib/libnettle.so.8"),
)
_POLICY = "/inputs/policy.toml"
_KEYRING = "/inputs/archive-keyring.pgp"
_ENVELOPE = "/inputs/InRelease"


@dataclass(frozen=True)
class HandoffPlan:
    argv: tuple[str, ...]
    setup_fds: tuple[int, ...]
    cleartext_writer_fd: int

    @property
    def pass_fds(self):
        """Exact launcher inheritance set beyond stdio; no reusable socket."""
        return (*self.setup_fds, self.cleartext_writer_fd)


def _utc_second(value):
    if type(value) is not datetime or value.tzinfo is not timezone.utc or value.microsecond:
        raise ValueError("explicit whole UTC second required")
    return value.isoformat(timespec="seconds")[:-6] + "Z"


def compile_plan(
    *, platform, helper_sha256, manifest_sha256, archive_sha256, runtime_fds,
    policy_fd, keyring_fd, envelope_fd, cleartext_writer_fd,
    reference_time, not_before, not_after, policy_as_of, threshold,
):
    """Describe one fixed launch without reading, changing or opening anything.

    Future execution must provide separately authenticated policy/keyring and
    bounded sealed byte inputs (at offset zero, unique underlying descriptors).
    The cleartext writer must be the original write end of a fresh anonymous
    pipe, not a read/write pipe, socket or path. The supervisor must start the
    helper in a fresh outer session without a controlling terminal. Provide
    stdin at EOF and separate anonymous pipes for signer stdout and diagnostic
    stderr. Use a clean helper environment, close all other FDs, and inherit
    exactly pass_fds beyond stdio. Redirecting stdio alone does not detach the
    terminal, and --clearenv below governs only the sandbox payload. Keep the
    helper and payload in the supervised process group; do not start another
    session inside it. Preserve the outer lifetime and deadline, and never
    choose weaker namespace options after a setup failure.
    """
    identity = (platform, helper_sha256, manifest_sha256, archive_sha256)
    if any(type(part) is not str for part in identity) or identity != (
        PLATFORM, BWRAP_SHA256, MANIFEST_SHA256, ROOTFS_SHA256,
    ):
        raise ValueError("not the reviewed verifier candidate identifiers")
    return _compile_plan(runtime_fds, policy_fd, keyring_fd, envelope_fd, cleartext_writer_fd,
                         reference_time, not_before, not_after, policy_as_of, threshold)


def _compile_plan(runtime_fds, policy_fd, keyring_fd, envelope_fd, cleartext_writer_fd,
                  reference_time, not_before, not_after, policy_as_of, threshold):
    # Private composition seam for the executable-FD supervisor. The caller
    # must already hold an independently reviewed static helper and the same
    # exact staged inner candidate. There is no ambient executable lookup.
    if type(runtime_fds) is not dict:
        raise ValueError("invalid verifier runtime FD inventory")
    inventory = runtime_fds.copy()
    if (any(type(path) is not str for path in inventory)
            or inventory.keys() != {path for path, _mode in _FILES}):
        raise ValueError("invalid verifier runtime FD inventory")
    staged = tuple(inventory[path] for path, _mode in _FILES)
    setup = (*staged, policy_fd, keyring_fd, envelope_fd)
    all_fds = (*setup, cleartext_writer_fd)
    if any(type(fd) is not int or not 3 <= fd < (1 << 31) for fd in all_fds):
        raise ValueError("invalid verifier handoff FD")
    if len(set(all_fds)) != len(all_fds):
        raise ValueError("duplicate verifier handoff FDs")
    reference = _utc_second(reference_time)
    before = _utc_second(not_before)
    after = _utc_second(not_after)
    policy = _utc_second(policy_as_of)
    if not not_before <= not_after <= reference_time:
        raise ValueError("invalid signature time window")
    if type(threshold) is not int or not 1 <= threshold <= 16:
        raise ValueError("invalid signature threshold")

    args = [
        BWRAP,
        "--unshare-user", "--disable-userns",
        "--unshare-pid", "--unshare-net", "--unshare-ipc", "--unshare-uts",
        "--cap-drop", "ALL", "--die-with-parent",
        "--clearenv", "--setenv", "LC_ALL", "C",
        "--setenv", "SEQUOIA_CRYPTO_POLICY", _POLICY,
        "--dir", "/bin", "--dir", "/lib", "--dir", "/inputs",
        # Upstream v0.12.0 mounts fresh proc if and only if the PID namespace
        # differs. --unshare-pid above is mandatory; no --try/--share fallback.
        "--proc", "/proc",
    ]
    for (path, mode), fd in zip(_FILES, staged, strict=True):
        args.extend(("--perms", mode, "--ro-bind-data", str(fd), "/" + path))
    for fd, path in ((policy_fd, _POLICY), (keyring_fd, _KEYRING), (envelope_fd, _ENVELOPE)):
        args.extend(("--perms", "0444", "--ro-bind-data", str(fd), path))
    for target, path in _ALIASES:
        args.extend(("--symlink", target, path))
    for path in ("/bin", "/lib", "/inputs"):
        args.extend(("--chmod", "0555", path))
    args.extend((
        "--remount-ro", "/proc", "--remount-ro", "/", "--chdir", "/", "--",
        "/lib/ld-linux-x86-64.so.2", "--inhibit-cache", "--library-path", "/lib", "/bin/sqv",
        f"--time={reference}", f"--policy-as-of={policy}",
        f"--not-before={before}", f"--not-after={after}", f"--signatures={threshold}",
        f"--keyring={_KEYRING}", f"--output=/proc/self/fd/{cleartext_writer_fd}",
        "--cleartext", _ENVELOPE,
    ))
    return HandoffPlan(tuple(args), setup, cleartext_writer_fd)

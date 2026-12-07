# Phase 1: Debian mkosi prepared image recipe (source only)

This fixed recipe targets Debian 13/trixie amd64, KVM with UEFI (OVMF,
no Secure Boot in the first qualification), raw GPT disk with a FAT ESP
and ext4 root, one UKI, Debian Incus 6.0.x with `dnsmasq-base` prepared,
and no initialized runner plane. It is not an OCI/rootfs image or a fallback
for BIOS, ZFS, existing servers, or particular cloud import APIs. It does not
run first boot, install on a host, or create an approval receipt.

The [Debian mkosi 25.3 manual](https://manpages.debian.org/trixie/mkosi/mkosi.1.en.html)
documents bootable raw disk output, UKI, and partition definitions. Incus,
its backend and client must share the exact [Debian package build](https://packages.debian.org/trixie/incus).
Incus' dependency can otherwise permit the Lua package variant; this recipe
pins the intended `dnsmasq-base` package explicitly.

## Offline inputs and renderer

An authorized operator commissions four protected local files in one bundle:

- `debian-input-lock.json` uses the repository's existing Debian lock decoder.
  Populate it with the **complete** resolved image package set, including
  essential packages, transitive dependencies, kernel/EFI tooling and intended
  initialization/SSH prerequisites. Do not reuse the narrow bridge dependency
  lock. Resolve the complete list against the independently authenticated
  Debian snapshot and verify every Debian signature/index and .deb with the
  existing protected-guest evidence tools. The current lock format limits
  this profile to 256 unique amd64/all names; a larger closure is unsupported.
  This renderer checks coverage of a fixed minimum plus exact consistency
  between the supplied complete lock and mirror, not SAT dependency closure.
- `mirror.tar` is an uncompressed, ordinary regular-file/directory archive
  of a dedicated flattened local `trixie/main` mirror. Reuse the locked
  exact package paths and bytes from the reviewed original Debian suites.
  Include only those packages, `dists/trixie/InRelease` and its exact
  uncompressed `main/binary-amd64/Packages` index. Sign the flattened
  metadata with a separately commissioned build-mirror key, not an ad hoc
  replacement for the original Debian signature proof. Require a finite
  valid-until. The renderer checks tar paths, no aliases/duplicates/hidden
  trailing content, exact .deb hashes, exact index rows and its own checksum
  in the pinned InRelease envelope. It does **not** check the OpenPGP signature.
- `mirror-keyring.gpg` contains the independently commissioned mirror signer
  only. `builder.tar` is the exact independently reviewed immutable builder
  artifact (Debian mkosi 25.3 + approved apt/dpkg, systemd/UKI/repart/filesystem
  tools and dependencies). The renderer measures bytes; it does not parse or
  trust this runtime by its filename or inspect how it would be executed.

Supply all four SHA-256 pins separately from the bundle. The renderer emits
configuration text (not shell commands) or refuses without a partial profile:

```sh
python3 -B render.py BUNDLE --lock-sha256 LOCK_PIN --builder-sha256 TOOLS_PIN \
  --repo-sha256 MIRROR_PIN --keyring-sha256 MIRROR_KEY_PIN
```

## Boundary for a later approved disposable qualification

Place the generated mkosi.conf beside the exact checked-in repart and sandbox
trees in a standalone clean build directory. A later qualified launcher must
supply the exact checked mirror and key read-only at the fixed
`/run/garm-clean-build/{mirror,mirror-keyring.gpg}` sandbox paths, use only the
pinned builder, and give the build no network or ambient configuration,
sources, package caches/directories (including ambient mkosi.packages),
repository keys or profile overrides. Do not use
a second unverified extract or fall back to a broader configuration on error.
The checked-in APT sandbox replaces mkosi 25.3's stock LocalMirror source,
which [otherwise sets no Signed-By](https://raw.githubusercontent.com/systemd/mkosi/v25.3/mkosi/distributions/debian.py)
and [would render Trusted: yes](https://raw.githubusercontent.com/systemd/mkosi/v25.3/mkosi/installer/apt.py).
The eventual runner must assert the effective APT configuration has this one
source and exclusive key, verifies InRelease and validity, and fails closed on
an unavailable local bind or invalid signature. Do not weaken APT trust to
get a build to pass. A wrongly signed mirror may pass standalone rendering.

The configuration pins source timestamp and partition seed to narrow variance,
retains package status for inspection, and removes reusable IDs, prebuilt
SSH/Incus keys and repository sources. These removals do not prove the absence
of cloned identities everywhere: inspect the output independently, fail if
state exists, and generate unique identities in separately commissioned
per-instance first boot. Do not bake authorized users' keys. Prove the
actual selected dependency closure by comparing installed inventory to the
complete lock; exercise exact tools with no offline pinnings bypass; inspect
the original output read-only, then boot two disposable copies to demonstrate
native UEFI boot, fresh IDs/keys, pristine API and the existing clean-only
initialization gate. Record exact disk digest for the existing independent
image verifier. No actual build, bootability, byte-for-byte reproducibility,
or production platform compatibility is claimed by this source profile.

Tests: `python3 -B -m unittest -v test_render.py`. Fixtures have synthetic
bytes and a deliberately invalid signature; they never run mkosi, APT or
dpkg, build a package, mount a disk or boot a guest.

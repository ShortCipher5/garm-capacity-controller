# Raw clean-image inspection

This source produces the current verifier's exact `inspection.json` data,
not a profile, a signature, a receipt, host attestation, or authority to
boot or enroll a runner. It has no live integration. A second reviewer
must verify the output and supply the exact inspection pin independently
of the bundle producer.

## Custody and supported disk

Use a dedicated, disposable offline Linux review environment (unprivileged
reviewer, independently enforced no-egress network namespace, no real
operator credentials, other disks or co-tenants). Commission the locally
installed Debian Python/libguestfs/QEMU and fixed appliance dependencies
first. Stage a trusted fixed libguestfs appliance under
`/usr/local/lib/garm/clean-inspection-appliance` with protected
`kernel`, `initrd`, `root` and `README.fixed`; host QEMU is
`/usr/bin/qemu-system-x86_64`. Neither is accepted from the bundle.
The scanner disables appliance networking, selects the direct backend,
ignores libguestfs environment configuration, and creates no network
connection itself. It expects loopback only as an additional check
rather than as proof of runner isolation.

Supply one protected, immutable-for-the-run bundle directory containing
`image.raw` (regular, one hard link, <=128 GiB) and `build-review.json`.
The scanner hashes the image before and after and supplies only its held
descriptor's kernel path to QEMU as a local file, explicitly `raw` and
read-only. It uses one GPT disk with two partitions only: a FAT EFI system
partition containing the fixed fallback amd64 PE/EFI application and a
Linux root-x86-64 ext4 partition. Before **any** mount, the appliance call
`tune2fs_l("/dev/sda2")` reads the superblock through its fixed list-only
`tune2fs -l` API. The supported e2fsprogs output must show exactly
`Filesystem state: clean`, an internal `Journal inode: 8`, and the
allowlisted Debian ext4 feature subset. A duplicate field, missing field,
external journal, orphan state, `needs_recovery`, unknown feature, or
unrecognized filesystem state refuses inspection before mounting. The
root is still mounted inside the appliance with `ro,noload`. This is
not a full filesystem consistency check or a promise about a differently
versioned appliance; qualify the installed API and its output separately.
No guest execution, host or FUSE mount, host devices, machine
boot, or disk format autodetection is requested. The PE header alone
does not verify firmware bootability, UKI contents or Secure Boot.

## Independently reviewed provenance

The reviewer authenticates site-approved signed Debian InRelease and
exact Packages index to binary-artifact SHA-256, records which exact .debs
were used (including transitive Incus prerequisites below), matches binary
payloads against those exact authenticated archives, and reviews the
build attestation for this exact sealed image. This must also cover no
runner-plane packages, activation, or injected behavior/credentials
beyond the scanner's explicit clean scope. Obtain the review-file hash
from that independent reviewer, never from untrusted image delivery.
An attacker supplying both a file and its hash has not supplied review.
The scanner **does not verify upstream Debian signatures itself** or use
unsigned in-image dpkg fields to infer archive provenance.

`build-review.json` is canonical sorted compact UTF-8 JSON with one final
LF, an exact object:

- `schema`: `garm-tier2-clean-bootstrap-build-review/v1`
- `profile`: `debian-trixie-amd64-clean-uefi/v1`
- `image_sha256`, `image_size`, `recipe_sha256` (independently reviewed
  exact controller pristine-init source), `build_attestation_sha256`
- `packages`: exactly `incus`, `incus-base`, `incus-client`, and
  `dnsmasq-base`. Each has exact `version` (Incus 6.x or 7.x), `architecture: "amd64"`,
  `deb_sha256`, `inrelease_sha256`, and `packages_index_sha256`.
  Add `payload_sha256` only for incus-base (/usr/libexec/incus/incusd),
  incus-client (/usr/bin/incus), and dnsmasq-base (/usr/sbin/dnsmasq).
  Obtain payload digests from the authenticated .deb, not by reading
  the image under inspection.

The appliance compares actual dpkg status and those binary bytes, refuses
pending package updates and triggers (both status and queue), and checks
fresh Incus state, runner-plane directories/packages/systemd entries,
machine ID and SSH keys. Runtime/environment facts outside the explicitly
supported layout require independent review. Unknown or partial states,
symlinked guest work roots, or unsupported layouts are refused rather than
declared empty. Phase 1 installer/host authorization is separate.

On the already isolated reviewer execution environment, with the reviewed
bundle and pins only:

```sh
env -i PATH=/usr/bin:/bin LANG=C /usr/bin/timeout --kill-after=30s 20m \
  /usr/bin/python3 -I -B inspect_image.py BUNDLE \
  --image-sha256 IMAGE_PIN --recipe-sha256 RECIPE_PIN --review-sha256 REVIEW_PIN
```

Output is written only to stdout after the held artifact and custody checks
finish; preserve it separately for the upstream verifier after review.
Run synthetic tests without appliance dependencies:

```sh
python3 -B -m unittest -v test_inspect_image.py
```

Source contracts: [libguestfs Python API](https://libguestfs.org/guestfs-python.3.html),
[libguestfs list-only tune2fs_l API](https://libguestfs.org/guestfs.3.html#guestfs_tune2fs_l),
[e2fsprogs 1.47.2 superblock labels](https://github.com/tytso/e2fsprogs/blob/v1.47.2/lib/e2p/ls.c),
[e2fsprogs 1.47.2 feature names](https://github.com/tytso/e2fsprogs/blob/v1.47.2/lib/e2p/feature.c),
[Debian apt-secure](https://manpages.debian.org/trixie/apt/apt-secure.8.en.html),
and [Debian archive authenticity chain](https://www.debian.org/doc/manuals/debian-handbook/sect.package-authentication.en.html).

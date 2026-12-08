# Optional fixed-helper image filesystem observation v2

This is a separate offline contract for exactly one addition to an independently reviewed pristine v1 image: the fixed prepared-configured diagnostic helper v1. It does not change the v1 inspector, builder, image profile, or issuance. An ordinary v1 review cannot opt in implicitly; this output is not a v1 receipt, enrollment, boot proof, installed commissioning, or command authorization. No builder, image, deployment, privileged login or service action is supplied.

## Independent inputs and explicit opt-in

The reviewer, not an untrusted image or requester, supplies exact SHA-256 pins from protected review custody for four bundle files:

- `baseline.raw` and its ordinary `baseline-build-review.json`: the independently approved pristine v1 anchor.
- `image.raw` and `build-review-v2.json`: the candidate with the explicit `debian-trixie-amd64-clean-uefi-fixed-helper/v2` profile.

The v2 build review is canonical JSON (sorted keys, compact separators, one newline), with exactly these fields: `schema` (`garm-tier2-clean-bootstrap-fixed-helper-build-review/v2`), `profile`, `image_size`, `image_sha256`, `recipe_sha256`, `baseline_image_sha256`, `baseline_build_review_sha256`, `build_attestation_sha256`, `helper_sha256`, and `helper_manifest_sha256`. It must bind this helper release's exact manifest, source recipe, and independently pinned baseline. Do not generate new pins from the candidate to make a failed check pass.

Run only in a separately approved nonroot scanner with v1's fixed local guestfs/QEMU appliance, independently isolated from external networking, no guest root code execution, and the commissioned outer timeout and resource limits. Select v2 explicitly via `--profile debian-trixie-amd64-clean-uefi-fixed-helper/v2` and pass all four pin flags listed by `python3 -I inspect_prepared_image.py --help`. Unsupported input or missing authority yields no observation; there is no fallback. The included tests use synthetic in-memory guest objects and do not start a real scanner.

## Exact observational boundary

- Reuses the byte-pinned v1 checks and held raw artifacts. Both images must pass the existing GPT, clean ext4, UEFI, pristine Incus, package and credential checks. Mounts occur only inside the fixed guestfs appliance: EFI read-only, root read-only with no journal load. The EFI partition digest must match.
- Every supported path in the mounted root is inventoried without following symlinks. The contract compares regular file bytes, UID/GID/mode, all visible xattrs (including ACLs and file capabilities), symlink targets, and hardlink groups by path. The entire baseline namespace must be present with equal observed metadata and content. Unknown file types, unresolved inventory errors or bounds never yield success. Raw block allocation, inode numbers, timestamps, out-of-band boot settings and installed-host behavior are not attested.
- The **only added path** is the pinned helper at `/usr/local/libexec/garm-prepared-configured-v1`, root:root, mode `0500`, exact byte count/digest, no xattrs and exactly one link. The parents must already exist as protected real directories. Symlinks that would introduce a helper or ancestor alias are refused, including formerly dangling links. There are no other added files regardless of naming; known runner-plane names, keys and local principals are refused even in the baseline. Trust in the independently approved baseline remains necessary: enumeration does not establish semantic safety of unrelated code already in it.
- Output is `garm-tier2-clean-bootstrap-fixed-helper-filesystem-observation/v2` with `scope=offline_image_filesystem_only` and `command_authority=none`. It grants no launch, credential, service, SSH, sudo, enrollment or monitor capability. Protected delivery, freshly verified boot, runtime files, the restricted execution envelope and an independent installed commissioning decision are separate.

The scanner's link-safe inspection uses [libguestfs lstat, readlink, xattr and checksum APIs](https://libguestfs.org/guestfs.3.html); the appliance's build, mounting policy and library qualification remain independent prerequisites.

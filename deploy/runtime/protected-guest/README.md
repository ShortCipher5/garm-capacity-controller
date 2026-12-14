# Offline protected guest assembly (unqualified)

Accepts previously verified private Linux staging and an independently reviewed
JSON lock. Never downloads, signs, installs, imports, runs, or configures an
image. Trust the lock digest only from a separate review channel. The input
digests are not themselves proof of vendor provenance.

The v1 lock names schema protected-guest-assembly-v1, exact source commit,
architecture (x86_64 or aarch64), fixed Unix epoch, runner_release, non-root
runner_uid and runner_gid, runner_bundle_sha256, input_digests (base_rootfs,
runner_archive, go_toolchain) and files (relative path mapped to sha256 and mode
0444 or 0555). It includes the reviewed compiled #508 executable at
/usr/lib/garm-capacity/protected-init, /opt/actions-runner/bin/Runner.Listener,
and /opt/actions-runner/bin/Runner.Listener.dll.
Runner bundle SHA-256 covers the sorted compact JSON map of paths relative to
opt/actions-runner and their file hashes, restricted to `bin/` and `externals/`.
Do not stage runner-root scripts, credentials, JIT config, or links in the bundle.

    python3 -B -m unittest discover -s deploy/runtime/protected-guest -v
    python3 -B deploy/runtime/protected-guest/assemble.py --help

Only inventoried regular files and reviewed links are packaged. A link row
has exactly one field, target, matching the staged readlink bytes. Relative
links may resolve to inventoried regular files or directories (including a
usr-merge alias such as bin -> usr/bin). Absolutes, root escape, cycles,
unknown targets, runtime-only paths, and children under a link are refused.
The init stays a pinned regular file; v1 requires all runner bundle entries to
be regular. The build
never follows links, and does not implicitly rewrite absolute distro links. Use trusted caller-selected staging and output ancestors. An
output directory is exclusive. An I/O failure may leave an incomplete attempt
without its final receipt. Plain USTAR metadata/rootfs members have fixed epoch,
owner, and order. The receipt explicitly does not qualify boot or signatures.

Regular payloads stream into a private temporary directory on the destination
filesystem. The assembler hashes the exact bytes copied into the tar and
publishes the two archives only after validating the source. The final receipt
is published last. The v1 cap stays at 512 MiB per regular file and 512 MiB
aggregate regular-file contents (tar headers and padding are not included);
there is no size override. Larger images need an independently reviewed,
versioned budget. The temporary directory requires space for the output archives.

Before any installed use, verify actual upstream artifacts, compile and pin
the real init ELF, complete guest dependencies and owner-approved PID1/profile
configuration, then exercise the original protected guest on isolated hardware.

## Check an assembly before an isolated boot review

`python3 preflight_artifacts.py --help` lists the required reviewed source commit, lock SHA-256, exact upstream archives, and independently recorded rootfs/metadata SHA-256 pins. Supply artifacts from a trusted staging directory. Verify vendor provenance separately. A passing preflight is a byte comparison only: it does not import, boot, or qualify an image.

## Compare a supplied runner ELF report offline

The diagnostic compares independently pinned interpreter, library and `DT_NEEDED` mappings with a supplied report. It lists dynamic .NET dependencies separately. It does not read or execute ELF binaries, verify symbol versions or file bytes, resolve dynamic dependencies, or qualify boot.

## Stage a reviewed runner archive offline

`python3 stage_runner.py --help` shows the required archive, independently pinned lock hash, and new destination. Only locked `bin/` and `externals/` entries are published (v1 regular files only). Upstream scripts and credentials are not staged. Use a trusted destination parent. An interruption during publication can leave a partial destination; do not use it as an accepted staging directory or silently retry into it. This program does not fetch, execute, install, or qualify a runner.

## Optional offline runner runtime comparison

After `stage_runner.py` has staged the original reviewed archive, `python3 -B runner_runtime_metadata.py --help` lists the required original archive, staging directory, locked inventory and separately reviewed expected archive, lock and runtime version pins. The command rechecks the original archive hash, reads only the locked regular runtime metadata and three core runtime files for Linux x86_64 from `bin/`, and reports their exact hashes and the runtime-pack version asserted by that metadata. The dependency metadata must mention each of the three asset basenames once in the matching runtime pack; a basename mention is not proof of any exact canonical producer asset path. Its success is not an upstream signature, supply-chain attestation, binary ABI check or boot qualification. No files are written; no runner or vendor scripts are executed. Use trusted directory ancestors. A missing or conflicting exact metadata shape is refused; inspect the real archive offline before changing supported shapes or pins.

## Optional versioned Node link staging

Staging lock `protected-runner-stage-v2` adds a nonempty `links` object mapping exact archive paths to literal link targets. Only a subset of the six reviewed Node vendor mappings can be declared; the archive is rejected if any selected link is undeclared or mismatches its pin. A declared link must resolve lexically to a separately pinned executable regular file in the same Node tree. Links and regular files share the same 12,000-leaf limit. Version 2 retains the unscoped path alphabet.

Staging lock `protected-runner-stage-v3` permits independently pinned npm scoped files under the two reviewed Node 20 and Node 24 npm prefixes, with a separate exact scope allowlist for each. Scoped directories must be ancestors of pinned regular files; a scope name alone grants no permission to stage a member. The same exact vendor link requirements apply when links are present. Versions 1 and 2 retain their existing behavior.

## Optional unqualified stage-v3 assembly and preflight

This route requires `protected-runner-stage-v3` and an independently reviewed
`protected-guest-assembly-v3` lock. Stage the approved input into the previously
absent `opt/actions-runner` directory under the private staged root. Use trusted
ancestor directories for staging, output, both locks and every preflight input.
Supply expected SHA-256 values and the expected source commit through the review
channel rather than computing expected values from the files being checked.

The v3 assembly lock binds `runner_stage_lock_sha256`, `runner_layout_version`
(`protected-runner-layout/v3`), and `image_profile` (`id`,
`max_file_bytes`, `max_payload_bytes`, `max_rootfs_members`). Each regular file
row also has an exact `size`; the runner rows must match the pinned stage
inventory's sizes, modes, hashes and literal link targets. The scoped runner
layout has a separate 1 MiB canonical encoding limit shared with the Go format.
V3 is limited to a reviewed x86_64 profile and does not raise the 512 MiB limits.
V1 and staged v2 data are not reinterpreted.

```sh
python3 assemble.py --staged "$STAGED_ROOT" --destination "$ASSEMBLY" \
  --lock "$ASSEMBLY_LOCK" --expected-lock-sha256 "$ASSEMBLY_LOCK_SHA256" \
  --expected-commit "$SOURCE_COMMIT" \
  --runner-stage-lock "$STAGE_LOCK" --expected-runner-stage-lock-sha256 "$STAGE_LOCK_SHA256"

python3 preflight_artifacts.py --assembly "$ASSEMBLY" \
  --lock "$ASSEMBLY_LOCK" --expected-lock-sha256 "$ASSEMBLY_LOCK_SHA256" \
  --expected-commit "$SOURCE_COMMIT" \
  --runner-stage-lock "$STAGE_LOCK" --expected-runner-stage-lock-sha256 "$STAGE_LOCK_SHA256" \
  --base-rootfs "$BASE_ROOTFS" --runner-archive "$RUNNER_ARCHIVE" --go-toolchain "$GO_TOOLCHAIN" \
  --expected-rootfs-sha256 "$REVIEWED_ROOTFS_SHA256" --expected-metadata-sha256 "$REVIEWED_METADATA_SHA256"
```

The receipt binds the exact stage lock, layout version, image profile and
verified archive bytes. A successful read-only preflight verifies bytes against
the independent pins. It does not establish vendor signatures or release
approval, import or execute an artifact, prove PID 1 compatibility, or make a
guest eligible to boot or deploy. The current positive integration test uses
only synthetic non-executable fixture data.

## Fixed stock-runner v4 assembly profile (unqualified)

`protected-guest-assembly-v4` accepts only the reviewed stock 2.338.2 Linux x64
archive pin and the `gha-2-338-2-linux-x64-debian13-v1` profile. It retains the
stage-v3 lock, 512 MiB per-file, 20,000-member ceiling and explicit inventory
checks, but bounds the rootfs regular-file aggregate at 1 GiB. Older assembly
and layout bounds are unchanged. The larger budget is not Debian provenance
evidence: exact independently reviewed base rootfs, toolchain, source, lock and
image pins remain mandatory.

The staged root must also hold the 0444 regular file
`usr/lib/garm-capacity/protected-runner-layout-v4.json`, containing the same
canonical sorted compact JSON shape as v3. V4 separately caps that document
at 2 MiB and hashes it with the domain `garm-protected-runner-layout/v4` followed
by a NUL byte. Its exact raw hash, size and mode must match the assembly
inventory. V4 uses a distinct assembly receipt schema and the same boot and
signature non-claims as v3. An image is not remotely or locally eligible to
boot until its independent source and output pins and installed gate pass.

V4 requires the exact relative usrmerge links `sbin -> usr/sbin` and
`usr/sbin/init -> ../lib/garm-capacity/protected-init` in the reviewed
inventory and on disk. This lets Incus start its default `/sbin/init` as the
same inode as the pinned protected init. A copy or a systemd fallback is not
accepted. The assembler verifies both links and does not set Incus runtime
options.

The v4 inventory must include exactly two empty, root-owned mode-0600
regular marker files at `var/lib/garm-capacity/.protected-runner-layout` and
`run/garm-capacity/.protected-runner-layout`. Only these paths receive the
0600 allowance; only that exact marker is permitted under `run/`. Do not
preseed journals or guest bootstrap/JIT credentials. An installed boot must
separately verify that its `/run` mount does not hide the required marker.

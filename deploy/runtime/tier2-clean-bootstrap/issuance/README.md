# Offline prepared-instance issuance

This renderer fills the format gap between already reviewed image artifacts and an
independently witnessed launch of one prepared Debian host. It does not inspect
a provider, authenticate a reviewer, create a host or generate keys. It never
places a file, configures SSH, connects to a host or authorizes deployment.

Use a protected local directory containing exactly these consumed files
(owner must be root or the commissioning operator; no group/world write,
symlinks, hard links or special files). Both inputs are sorted compact ASCII JSON
with exactly one final LF:

- `artifact-receipt.json` is the exact stdout from the [offline prepared-image
  verifier](../README.md). It must report `prepared_artifacts_verified` and
  `deployment_authorized: false`.
- `launch-review.json` uses `schema: garm-tier2-clean-instance-launch-review/v1`.
  Copy the exact `profile_sha256`, `image_sha256`, `inspection_sha256`,
  `recipe_sha256`, `incus_version`, and `dnsmasq_base_version` from the
  independently reviewed artifact, and set `artifact_receipt_sha256` to the
  hash of its full bytes. Record the witnessed original `instance_id` and
  controller `target_id` (1–64 ASCII identifier characters, no dots or paths),
  exact `ssh_host_key` (one canonical OpenSSH `ssh-ed25519 BASE64` without
  comments), `machine_id_sha256` (exact raw machine-id file digest),
  lowercase nonzero kernel `boot_id` UUID, and independently approved
  `issued_at` and `expires_at` (UTC RFC3339 whole seconds, currently valid and
  at most 24 hours apart). No extra fields.

The reviewer must establish which immutable image was actually booted on that
original instance through independent provisioning evidence, and observe the
fresh machine/boot/SSH identities through an approved control channel. Never
derive a launch review solely from data supplied by the guest, from its address
or label, or from the image builder's own unreviewed documents. Obtain the two
expected SHA-256 pins from separately approved records, not from the input
directory or the subject whose facts are being checked. Hash equality verifies
exact reviewed bytes, not a signature or anyone's identity.

```sh
python3 -I -B issue.py BUNDLE \
  --artifact-receipt-sha256 APPROVED_ARTIFACT_PIN \
  --launch-review-sha256 APPROVED_LAUNCH_PIN
```

The JSON wrapper written to stdout has `deployment_authorized: false`,
`host_receipt` and `host_provision_sha256`, and `controller_baseline` and
`controller_baseline_sha256`. Hash the decoded strings as exact ASCII bytes;
do not pretty-print or add/remove a newline. The host receipt is sorted,
compact, LF-terminated `garm-tier2-clean-instance-issuance/v1` with
`artifact_receipt_sha256`, `launch_review_sha256`, those six artifact fields,
and the seven identity and time fields above. The controller baseline is
compact in the existing Go `CleanBaseline` field order and has no ending LF.
Its `host_provision_sha256` binds the exact host receipt bytes.

Production acceptance, separately authorized protected receipt placement,
controller pinning, current live checks and the initial setup journal remain
outside this tool. Reboot or image/identity/target changes require independent
review again; this source has no provider or signing integration, and creates
no host authority.

Synthetic tests: `python3 -B -m unittest -v test_issue.py`.

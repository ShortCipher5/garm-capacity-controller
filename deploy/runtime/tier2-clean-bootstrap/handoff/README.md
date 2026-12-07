# Clean-Host Commissioning Handoff and Delivery

This module wires the offline boundary between:

1. `verify.py` (`artifact-receipt.json`, independently pinned by `--artifact-receipt-sha256`)
2. An independent original launch observation (`launch-observation.json`, independently pinned by `--launch-observation-sha256`)
3. `issuance/issue.py` (`host_receipt` and `controller_baseline`)
4. Protected controller and per-host delivery files, with first-boot uniqueness checks and idempotent lost-result recovery.

## Guardrails

- Never mint both sides of an independent approval: `reviewer_role` cannot be `image_builder` or `candidate_host`, and the artifact and observation pins must be distinct and supplied externally.
- Never treat an image import or guest self-report as host identity: `observation_channel` must be `provider_serial_console`, `hypervisor_out_of_band`, or `commissioned_provisioner_control`, and `first_boot_unique` must be `true`.
- Never turn a stale observation into a fresh grant: `observed_at <= issued_at <= now < expires_at`, observation-to-issuance lag <= 1 hour, and total validity <= 24 hours.
- Never reuse `instance_id`, `boot_id`, `machine_id_sha256`, or `ssh_host_key` across instances.
- Safe recovery on lost results: re-running `deliver` with the exact same pins verifies existing `0600` owner-only files byte-for-byte without overwriting or re-minting; any mismatch or metadata drift fails closed.
- Output always carries `deployment_authorized: false`.

Synthetic tests: `python3 -B -m unittest -v test_handoff.py`.

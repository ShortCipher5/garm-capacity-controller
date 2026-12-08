# Supported clean Debian onboarding: prepared stock baseline

Phase 1 makes Add Server initialize a positively reviewed **pristine** stock-dir
Incus daemon from a separately prepared Debian 13 amd64 image. It does not
apply a package transaction to a connected host. Prepared means the expected
Incus and bridge-helper packages are already installed but Incus has no
project/pool/instance setup, and no enabled monitor or runner is assumed.
Phase 2 adds separately guarded package changes on supported existing or
partially configured hosts. This runbook is not authority to provision,
install on, or change a live host.

## Prepare and commission outside Add Server

1. Have the image builder prepare the exact supported Debian packages and
   produce the image and independent inspection evidence. Use the
   [offline clean-bootstrap verifier](../../deploy/runtime/tier2-clean-bootstrap/README.md)
   to check the reviewed profile, image bytes, inspection and exact recipe
   pins. Its output authorizes nothing on a real host. Distribution or
   building of image bytes is separate from verification. The source-only
   [mkosi profile renderer](../../deploy/runtime/tier2-clean-bootstrap/mkosi/README.md)
   and [independent disk inspector](../../deploy/runtime/tier2-clean-bootstrap/inspection/README.md)
   cover one Debian 13 amd64 BIOS-free KVM/UEFI raw disk format. They do not
   authorize a build, host import, or provisioning. Qualify actual isolated
   signing/expiry enforcement, image bootability, and per-instance issuance
   separately; synthetic suites exercise only contract and rejection cases.
2. Have an authorized provisioner bind one issued image to one exact
   independently identified target, with a fresh machine ID, boot identity,
   SSH host key and distinct daemon/client keys, never copied credentials
   from the image. Provisioning must yield an independently protected
   per-host issuance receipt at the fixed root-owned path
   `/etc/garm/tier2-clean-host.json`, bound by the controller’s independent
   `host_provision_sha256` pin. Use the [offline issuance renderer](../../deploy/runtime/tier2-clean-bootstrap/issuance/README.md) with two separately pinned inputs; it does not provision machines or establish launch facts. An offline image hash alone cannot identify
   what an existing server booted. Do not infer a clean machine from an
   absent daemon, empty package query, a username or an IP address.
3. On the controller, configure the existing pinned SSH target and setup
   credential, private connector bootstrap, and its exact
   `incus_onboarding` profile with `trust_from_setup` pointing back to that
   target. Only the server-owned optional `clean_baseline` configuration
   selects this lane. Its `file` is an absolute owner-only file and `sha256`
   is an independently predetermined pin for its exact bytes. Set
   `host_receipt_file` to the protected controller-side copy of the exact host
   issuance bytes. The controller checks its baseline hash, validity window,
   configured target ID and actual pinned SSH public key before use. Missing or
   expired issuance keeps only that clean setup unavailable. The canonical
   document is an `incussetup.CleanBaseline` JSON value, with this field
   order: `profile_sha256`, `image_sha256`, `inspection_sha256`,
   `recipe_sha256`, `host_provision_sha256`, `machine_id_sha256`, `boot_id`,
   `incus_version`, `dnsmasq_base_version`, `issued_at`, `expires_at`.
   Use exact UTC RFC3339 timestamps and the short independently reviewed
   validity window. Do not store a private key in this document. Stock dir
   only; a ZFS intent or bridge-package apply capability cannot share it.

## Inspect, confirm, and preserve

- The same Add Server Inspect action uses the pinned SSH identity and
  requires the exact commissioned machine/boot, matching prepared package
  and bridge-helper evidence, and current pristine daemon. A server-side
  approval binds this fresh exact observation, not just a display label.
  The browser supplies no image details, pins, commands, or install plan.
- Review and confirm initialization explicitly. The existing one-attempt
  journal holds ambiguity. Before any initialization the host re-observes
  the same prepared facts. This lane initializes Incus and verifies the
  scoped private connector; a verified result can hand off to the existing
  disabled enrollment path. It does not install packages, enroll a new
  monitoring principal, create/import a ZFS pool, start runners, or activate
  placement. Stock repository-origin restrictions still apply.
- A missing or invalid receipt, changed boot/device/daemon/package,
  configured or partial setup, and unresolved outcome cannot mint a fresh
  prepared apply. Keep diagnostics and operator follow-up separate from
  mutations. Never retry through the ordinary package installer because an
  exact prepared review failed. Inspect instead of resending an uncertain
  request. No automatic rollback mutates existing projects or pools.

The draft observes no live hosts. Before any operator use, independently
qualify one exact authored image + known host, verify first-boot identity
and expiry/withdrawal, then exercise initial pristine setup, changed host,
already configured or partial preservation, VPN/private connector and
disabled enrollment on isolated approved equipment. Existing stock
administration remains separate. No deployment is implied by source CI.

# Prepared Debian baseline for clean-only Incus setup

This is an **offline commissioning contract**, not an image builder, host
installer, or authorization. It supports a reviewed, externally prepared
Debian 13 (trixie) amd64 raw host image containing distro-owned Incus 6.x or
7.x and an already-installed distro-owned `dnsmasq-base`. The prepared image
must have no initialized Incus configuration, pools, networks or instances,
no pending package updates/triggers, and no enrolled or enabled runner
placement or monitor. The intended subsequent action is the separately
authorized, source-pinned existing pristine Incus initialization, not the
legacy `missing` apt path. It does not set up ZFS or repair existing hosts.
There is no production baseline or build approval in this directory.

A trusted image builder produces the image separately, with the site's
approved Debian source/signature/dependency process. A separately authorized
reviewer must inspect that **exact image** offline, attest package versions
and provenance, journal/trigger emptiness, pristine Incus and disabled runner
plane, and independently review the exact controller initialization recipe.
This verifier cannot derive facts from the disk's contents, authenticate the
inspector, attest which image a server actually booted, or guarantee the
absence of arbitrary preinstalled behavior. Do not generate an inspection
from the desired properties or accept pins from the same unreviewed delivery
as the image. Do not copy test fixture values into real commissioning.

Image review is not live host attestation. Never clone an image's existing
machine ID, SSH host keys, Incus daemon keys or enrollment/monitor credentials
to a newly provisioned server. The image commissioning process must verify
that those identities are not baked into the reusable image. Generate fresh
per-instance identities using a separately trusted provisioning path, then
independently commission and verify them against the live boot and target
observations. A matching receipt cannot fill in any missing live identity.

Provide one locally protected directory with exactly these consumed names
(the verifier does not discover or process other files):

- `image.raw`: raw disk bytes, at most 128 GiB.
- `profile.json`: `schema: garm-tier2-clean-bootstrap/v1`, exact distribution
  `debian`, codename `trixie`, architecture `amd64`; `recipe` has
  `id: pristine-incus-bridge` and exact source `sha256`; `image` and
  `inspection` each have `sha256` and byte `size`; `incus_version` and
  `dnsmasq_base_version` are exact Debian binary package versions.
- `inspection.json`: `schema: garm-tier2-clean-bootstrap-inspection/v1`,
  `image_sha256` and `recipe_sha256` must match above. `packages` contains
  only the two named prerequisites `incus` and `dnsmasq-base` with exact
  `version`, `state: installed`, `provenance: debian-archive` and
  `architecture: amd64`. `package_journal`: `updates`, `triggers` both
  `empty`; `incus`: `configuration: pristine`, `storage: none`,
  `networks: none`, `instances: none`; `runner_plane`:
  `monitoring: disabled`, `enrollment: none`, `placement: disabled`.

After independent review, run only against the local bundle:

```sh
python3 -B verify.py BUNDLE --profile-sha256 PROFILE_PIN \
  --image-sha256 IMAGE_PIN --recipe-sha256 CONTROLLER_RECIPE_PIN
```

It streams exact image bytes and emits a deterministic local artifact receipt
only if independent pins, linked evidence and clean-only scope agree. No
mounting, process invocation, package execution, network access, cloud-init
generation, or server writes occur. The receipt has
`deployment_authorized: false` and is not a token. Host-side authorization
must independently bind commissioned machine/boot/SSH identity, current
observations and exact original first-init checks. On partial, preconfigured,
uncertain or changed hosts, refuse this path. Provisioning, boot measurement
and target qualification are separate operator actions.

Synthetic local fixture: `python3 -B -m unittest -v test_verify.py`.

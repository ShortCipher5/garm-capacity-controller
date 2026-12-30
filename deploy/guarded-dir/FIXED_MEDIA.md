# First commissioning with retained loop media

Only for the two disposable, dedicated pilot hosts, before first birth.
Keep the writer, pools and provisioning held. Preserve the original boot,
loop attachments, mountpoints, sealed C/D evidence, enrolled E database
and configuration, and dormant ledger and identity. Do not recreate,
remount, move, re-enroll or reset them to satisfy a check. If the original
host seal already exists, stop for a separate continuity review. This
procedure cannot replace a seal or authorize a reboot.

## Prepare the private onboarding input

Build and verify `capacity-dir-onboard` and `capacity-dir-lane-birth`
from the reviewed merge on both hosts. Refresh the latter's executable
hash in the reviewed system service set. Use the installed capsule's own
approved manifest, image, daemon and stage pins. No capsule rebuild,
stock binary change, schema change or new writer protocol is required.

1. Independently reconcile the physical host, current boot, original build
   records, sealed journals, paths and device identities. Work in PID 1's
   mount namespace. Keep private files and observations on site. Never
   derive approval from a discovery run alone.
2. Add the exact mountpoints to `preserved_boot_mounts`. Obtain the
   corresponding `preserved_boot_mounts` map from
   `capacity-dir-onboard check ONBOARDING`. Before setup an ineligible
   report is expected. Review each reason. Use the complete matching
   snapshot object for each `root`, including the **unique** statx
   mount ID, which differs from the first column of mountinfo.
3. Add `fixed_media` to that same onboarding JSON. Use an ordered array
   containing only `runtime` on A (observed loop 0) and `runtime`,
   `sealed-c`, `sealed-d`, `sealed-e` on B (observed loops 3, 0, 1,
   2 respectively). Recheck all values locally. All routes on one host
   must agree. Omission admits zero static loops.

| Fields per [entry](../../internal/dircustody/fixed_linux.go) | Required evidence |
| --- | --- |
| `role`, `root`, `backing` | Exact role above, preserved snapshot, absolute canonical backing path from sysfs. No links, nested mounts, alternate mounts, shared inodes or overlap with managed paths. |
| `device`, `inode` | Decimal backing file st_dev and st_ino from stat, cross-checked against LOOP_GET_STATUS64. These identify the outer file, distinct from the mounted filesystem's 7:N. |
| `loop`, `disk_sequence`, `loop_flags` | Numeric loop index, sysfs diskseq and exact numeric lo_flags from LOOP_GET_STATUS64. No encryption, offsets, partitions or size limits. |
| `options`, `super_options` | Literal comma-separated strings from field 6 and the last field of /proc/self/mountinfo respectively. Require one ext4 root at that exact mountpoint from /dev/loopN. Pin existing control flags. |
| Runtime only | `backing` ends in runtime.raw. Root is /var/lib/garm-dir-egress-authority/runtime. Require read-only loop and filesystem with ro,nosuid,nodev. Set `manifest` to the protected absolute canonical manifest path, `manifest_sha256` and `image_sha256` to independently reviewed lowercase digests. The tree, policy daemon and stage, LXC version and full image bytes are rechecked. Omit control fields. |
| Each control only | Pin control.ext4 under its corresponding sealed directory. Set `admin` to the original absolute AdminSecretDirectory on that mount, `intent_inode` and `intent_sha256` to the inode and SHA-256 of its original initial-provider-transition-intent.json. Omit runtime fields. |
| Each control's stock identity | Under the parent of admin, pin `database_inode` for garm-state/garm.db and `base_inodes` as an array for garm.toml, api-cert.pem and api-key.pem in that order. Use garm-config for held C and garm-config-initial-stage for D/E. Verify root custody of media and intent, stock UID 65530 for stock files, C's held v1 step 0 and D/E's completed v2 journals. The sealed provider tree must match the original stage on each volume. |

## Handoff in order

1. Review `capacity-dir-onboard setup-birth ONBOARDING` and the new
   `config_sha256` from `check`. Pin this typed digest in the birth
   config's `onboarding_sha256`, prospective scope and writer admitted
   host policy. Recompute and independently review dependent recipes,
   group, writer and gateway hashes. Prior offline draft hashes no longer
   establish a match. Repeat the private writer UID's
   `capacity-ledger prepare-dir-birth-scope --check-config` checks.
2. After independent site and keeper review, initialize only approved
   distinct keeper stores. Have CJ perform the reviewed birth-only setup
   with `setup-birth --apply`. Verify the durable boot snapshots, private
   directories, dedicated slice, policy, process set and distinct role
   identities. Run `capacity-dir-lane-birth check BIRTH` and, as root in
   the host view with empty runner directories,
   `capacity-dir-lane-birth inventory-check-unborn INVENTORY` **before the first
   seal**. The latter requires disabled inventory and performs a read-only
   unborn storage census. Keep ordinary inventory-check in ExecStartPre
   so restarts can inspect charged allocations. It emits no writer evidence. Any discrepancy
   holds. Verify the full live census can meet the existing 10-second
   client deadline. Never cache an earlier observation.
3. The authenticated commission observation must establish the original
   host seal before the live inventory challenge. Verify fresh independent
   complete empty observations for both hosts using the separately pinned
   inventory readers. For reconciliation collect anew only after the
   durable barrier. Static media never contribute a generation or prove
   retirement. Missing loops, unknown services, failed custody, stale
   fences and uncertain resources continue to hold.
4. Independently observe the original dormant ledger and identity, E
   successor and scoped routes. Inventory never opens SQLite or proves
   stock contents. Retain the separate live stock proof, original file
   identities, WAL-aware readback and signed reviews. With actual stock
   readback, review first-birth registration and the dormant cap-one
   group. Require a consistent SQLite backup, reviewed v33 activation,
   exact writer and gateway pins, restricted read-only GitHub access and
   signed route transition. Separate enablement and the live A-to-B test
   with original retirement and accounting evidence remain CJ's gates.

### Explicit private custody route

The default custody transport is loopback-only. For a measured, independently
reviewed private peer installation, include the exact canonical RFC1918 IPv4
address and port (not a URL) in the root-controlled commissioned configuration.
For example, use `172.31.254.1:9444` consistently for that host:

- Custodian: `listen` and `commissioned_private_address` both equal the address.
- Owner and central writer guarded-DIR entry: `custodian_endpoint` equals
  `https://172.31.254.1:9444` and `custodian_private_address` equals the address.
- Physical inventory route: `custody_status.endpoint` equals that HTTPS URL
  and sibling `custody_private_address` equals the address.
- Provisioner host route: `lease_endpoint` (and `reader_endpoint` where
  supplied) equals that HTTPS URL and `custodian_private_address` equals the
  address.

Keep each host's reviewed address, server certificate IP SAN, SPKI pin, and
distinct owner/inventory/writer-reader/lease client identities unchanged. This
does not commission the host, alter custody roles, or admit an unreviewed
route. Do not use forwarding, DNS, public listeners or wildcard binds.
Regenerate/review exact affected configuration digests before installation.
The disposable renderer emits loopback-only configurations and needs no opt-in.

Before startup run the writer's `serve --check-config` with the reviewed
configuration and matching service opt-ins. Correct each zero-based route
diagnostic on the original reviewed media through the commissioning process.
Static checks read local TLS and signing files and construct clients without
opening the ledger or dialing peers. They cover even detached entries still
in the file. Only startup can compare active owner leaves, provisioner
enrollment, inventory identities and provider authority to the original
ledger. Peer reachability, certificate acceptance and live observations
remain separate installed checks. Keep the pilot paused.

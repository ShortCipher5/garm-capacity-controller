# Tier 2 installed passive storage inspector

This successor replaces the prototype SSH sudo/Python command. It is shipped
as source only. The fixed SSH request is:

`/usr/bin/sudo -n -- /usr/local/libexec/garm/garm-tier2-storage-inspect`

The reviewer approves **only this installed executable with zero arguments**
for the selected existing administrator identity. On sudoers, an explicit
empty argument string means zero arguments; a command path alone can match
arbitrary arguments. Do not grant Python, a shell, a loader, OpenZFS commands,
package installation, arbitrary inputs as argv, or any other elevated path.
The program independently rejects any arguments.

## Commissioning boundary

Build the exact reviewed source as a static Linux executable
(`CGO_ENABLED=0 go build -trimpath -tags netgo,osusergo ./cmd/garm-tier2-storage-inspect`)
and independently review and pin the output bytes. The installed target must
own the file and every ancestor as root, with no group/world write, path
links, set-ID executable, or alternate names. The program measures its actual
running ELF inode against the protected installed path and executable digest,
rejecting a program interpreter or dynamic section. It never spawns a child,
loads an external library, opens a raw block device, or executes a storage
tool. The managed Linux kernel and local already-authorized Incus Unix
endpoint remain trusted platform boundaries.

The opt-in protected file `/etc/garm/tier2-storage-inspect.json` is compact
canonical JSON with keys in this order: `protocol` (value
`garm-tier2-storage-inspect/v2`), `profile` (value
`garm-tier2-storage-passive-linux/v1`), `enabled`, `target_id`,
`target_host_sha256`, `machine_id_sha256`, `executable_sha256`,
`expires_unix_ms`. The exact target host digest can be derived from the
reviewed server-owned Target via `Tier2StorageProbeHostSHA256`; this is not a
credential. The independently reviewed exact receipt SHA-256 is the entire
gateway `Tier2StorageProbePolicy`. Browser data supplies none of these
values. Missing, malformed, expired, unapproved or mismatched policy refuses
without a probe. Do not grant another general elevated command to make an
uncommissioned target pass.

## Evidence limits

The controller opens the existing pinned SSH inspection itself and bounds
both observations with one short lease. When Add Server also reviews the
bridge prerequisite, the same authenticated inspection feeds the passive
storage check. An unavailable passive check leaves the prerequisite review
available. The gateway rechecks the exact local
receipt after the first inspection before dialing for the probe and again after
pinned SSH authentication immediately before executing the fixed command. It will not promote a deserialized
or previously stored report into a new fresh probe. The second exact session
reads passive tool filesystem metadata, actual module/device-node metadata
(no open or ioctl of the node), and when the first read saw configured Incus,
rechecks the same local root-owned Unix peer, certificate, Incus version and
unambiguous default-profile binding. Missing/inactive/pristine/partial earlier
Incus state is not reasserted by the second session: any accompanying
tools/module observations are independent.

An installed tool's presence does not prove it is runnable or qualified.
Only explicit ENOENT on the module and device paths in the verified sysfs
profile means they were absent. Permission/I/O failure is unknown. Neither
module absence, tool absence, nor an empty output means empty disks. Imported
pool/dataset physical GUIDs and importable device state intentionally remain
unobserved by this passive profile. To add imported GUID evidence later,
commission a separate fixed read-only native collector with independently
reviewed no-autoload/runtime custody, no import/scan/mutations, and exact
local Incus topology pairing. Only separately reviewed Tier 1 installed
qualification can admit scaling. Nothing in this profile can write storage.

The synthetic fixture covers receipt/runtime mismatch, stale challenge,
static ELF rejection, root-binding drift, and independent observations. This
does not install or qualify a host.

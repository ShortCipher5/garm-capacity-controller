# Tier 2 installed read-only monitor inspector

`garm-tier2-monitor-inspect` is a zero-argument, static Linux read-only binary
for Add Server monitor onboarding and adoption.

## Commissioning boundary

- Build statically (`CGO_ENABLED=0 go build -trimpath -tags netgo,osusergo ./cmd/garm-tier2-monitor-inspect`)
  and install root-owned at `/usr/local/libexec/garm/garm-tier2-monitor-inspect`
  (mode `0555` or `0500`, no symlinks, no set-ID bits).
- Dispatch exclusively over a dedicated restricted SSH principal
  (`garm-tier2-monitor-inspect`) whose key is distinct from the setup/admin SSH
  key, Incus client keys, dashboard token, and writer credentials, using a
  forced-command entry with `no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty`.
- Opt-in root-owned receipt `/etc/garm/tier2-monitor-inspect.json` binds exact
  `target_id`, `target_host_sha256`, `machine_id_sha256`, `boot_id`,
  `executable_sha256`, `collector_sha256`, `restricted_wiring_path`,
  `restricted_command`, and `expires_unix_ms`.

## Read-only scope

- Verifies its own running ELF inode and SHA-256 against the pinned receipt.
- Reads `/proc/sys/kernel/random/boot_id` and `/etc/machine-id` before and after
  observation.
- Inspects `/usr/local/libexec/capacity-host-inventory` (exact SHA-256) and
  known alternate collector/service slots without executing any binary.
- Reports confirmed absence only when the fixed slot and all checked alternate
  slots return explicit `ENOENT`.
- Inspects the fixed restricted SSH forced-command wiring read-only; rejects
  unrestricted entries.
- Never installs, starts, restarts, modifies credentials, or launches a second
  pressure sampler. Held health timestamps come solely from the existing
  observer TLS listener's dedicated timestamp-only mTLS role.

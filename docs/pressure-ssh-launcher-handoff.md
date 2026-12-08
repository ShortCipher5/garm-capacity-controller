# Pressure-only SSH launcher handoff

Status: design contract only. The protected pressure launcher handoff and its
host-local issuer are not implemented. No pressure account or installed SSH
grant is provided. The shipped `capacity-host-inventory` and
`capacity-inventory-shell` binaries reject `garm-host-pressure-v1`; the
legacy inventory/headroom commands and account remain unchanged. An Add
Server passive binary-presence hint is not evidence that pressure can run.

[Host pressure v1](host-pressure-observation.md) describes the wire and
controller review. [The fixed procfs reader](../internal/hostinventory/pressure_proc_linux.go)
and [held executor](../internal/hostinventory/pressure_held_mount_linux.go)
require a separately reviewed procfs root descriptor, current boot and exact
host scope. The [local Incus continuity witness](../internal/incusbootwitness/continuity_linux.go)
can bracket one candidate read with an already-pinned Incus socket. That is
supporting evidence only: it cannot prove the procfs namespace, exclusive
listener ownership, boot or enrollment, or authenticate an SSH session. A
valid request string or a descriptor pointing to procfs is not a substitute
for the missing handoff.

## Required handoff

- Use a distinct reviewed non-root pressure SSH principal and credential. Bind
  the authorized key, the actual authenticated session, the installed
  pressure-only executable and its kernel UID/GID. Refuse reuse by inventory,
  headroom, ordinary admin or workload identities. Keep the protected launcher
  and its proof inaccessible to those roles and to the pressure process outside
  the single authorized invocation. A username, environment variable or
  client-supplied key fingerprint cannot substitute for the binding.
- A separately reviewed local owner retains custody of the exact host procfs
  root and binds it to the current enrolled host/Incus identity, kernel boot,
  mount namespace and actual mount/directory identity. Use the same held
  descriptor for the handoff; do not reopen a path or trust a caller's
  namespace, descriptor number, mount name, guest view or boot assertion.
  Check the defined protected handoff before use and ensure the same binding
  is still current before accepting the response. See the independent custody
  boundary in [runner disk startup](runner-disk-telemetry-local-startup.md)
  and the separate principal/private channel pattern in
  [protected Worker review](protected-worker-phase-review.md). Those contracts
  are examples, not grants for pressure.
- The trusted launch boundary passes that held descriptor and exact retained
  host scope to the existing executor for one authenticated session and one
  bounded attempt. Accept only the exact pressure token, no arguments, and
  confirmed empty stdin. No shell, PTY, forwarding, caller path, or default
  `/proc` fallback. Return one complete bounded v1 record only on success;
  malformed, expired, canceled or unproved handoffs yield no usable output.

## Lifetime and acceptance

Keep pressure disabled until the exact installed executable and private
handoff are independently qualified. Rotation, unenrollment, boot/mount change,
launcher restart or loss of current proof invalidates pending handoffs and
prevents old replies from reviving the controller's display lease. Bring a
replacement identity back only with fresh independent review; a repeated
name, UID or scope is not a renewal.

An isolated acceptance run must first show one successful pressure-only SSH
session using the real protected handoff and exact reviewed host descriptor.
Then refuse a legacy/headroom/admin principal, spoofed command environment or
inherited descriptor, a different boot/mount/host, wrong input, interruption,
and withdrawal or rotation during acquisition. Refusal must produce no
publishable metrics. This does not qualify capacity, admission, scaling, or
production rollout.

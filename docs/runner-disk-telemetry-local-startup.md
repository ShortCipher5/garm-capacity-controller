# Local runner disk telemetry: startup qualification only

The standalone command currently **does not listen or read TLS credentials**.
It validates the installed receive-side handoff, then refuses because no
independent stock allocation provenance is wired. No service, Compose stack
or live installation invokes it. The hosted matrix now also exercises the
actual built executable's refusal without inherited authority.

An independently authorized startup owner would pass the already-open runner
dir-pool directory as inherited FD 3 and one end of its already-connected,
unnamed Unix SOCK_SEQPACKET proof socket as FD 4. Both are checked before
opening the review; named, unconnected, stream and datagram sockets are not
accepted. The sender must start with matching non-root real/effective UID/GID,
no supplementary group other than its primary group, NoNewPrivileges, and no
effective, permitted, or inheritable capabilities. There is no storage pathname
argument, privilege change, namespace switch, or path-discovery fallback. Only the exact
opt-in argument **serve-reviewed** reaches startup checks. The fixed owner-only
/etc/capacity-runner-disk-telemetry/review.json is canonical one-line JSON with an
optional final newline and fields in this order:

    kind ("reviewed-local-runner-disk/v1")
    scope (object: host, pool, boot, mount_namespace, unique_mount_id, device_major, device_minor)
    directory_inode
    expires_at
    server_key_sha256
    client_key_sha256

Both hashes are distinct lowercase hexadecimal SHA-256 SPKI values, numbers are
JSON integers, and expiry is canonical UTC RFC3339Nano, no more than 30 minutes
ahead. Unknown, duplicate, missing or reordered fields and expired leases
are refused. These are reviewed expectations, not authority conferred by JSON.

The command compares the actual current kernel boot ID and locked-thread mount
namespace to those expectations. The same held descriptor must show the reviewed
inode and device. Its **ordinary** mount ID must resolve to exactly one current
ext4 mountinfo row on that device; its separately measured **unique** mount ID
must match the review. The two ID types are never compared to each other.
Unsupported kernels, malformed mount state, invisible mounts, and mismatches
do not satisfy the preflight. This is a local snapshot, not an attestation
against a privileged actor changing the host.

Before enabling the guarded server composition, a separately reviewed and
enforced supervisor must link the current authorized Incus process lifetime and
mount namespace, the exact loaded provider/project/dir-pool route, and the
identity of the held descriptor to that daemon's visible mount. A pool name,
the caller's namespace, an owner-file assertion, or even both mount ID checks
alone cannot substitute. Replacements and stale evidence must withdraw the
handoff. Ext4 project quotas can affect descriptor counters; the result does
not establish whole-mount headroom, future placement or scaling authority.

The unwired server composition is loopback-only (127.0.0.1:9447) with TLS 1.3,
verified client authentication, the exact separate client SPKI and client-only
role, HTTP/1.1, and bounded sockets and request sizes/deadlines. A future
authorized rollout needs existing dedicated client CA and server credentials,
validated through the owner-only secure file loader, and independently
qualified end-to-end TLS pass-through if used remotely. The source neither
creates a route nor installs credentials. Lease cancellation can withdraw the
listener; closing it would not prove an in-flight kernel read stopped.

## Local Incus custody component (not connected to startup)

For a reviewed direct (not systemd-inherited) Unix listener on exact standalone
Incus 7.0.2, the local verifier pins the listening process with the kernel peer
PID and a live pidfd, verifies approved daemon executable bytes, and checks
that the observer and daemon share the same current mount namespace and root.
Fresh fixed GETs recheck the exact expected project, runner, controller and
GARM pool tags, the instance's effective root storage pool and the live
directory driver's configured source. It does not conclude anything from
the instance's local device settings alone. Keep this Unix API access with
the independent local custody owner. Incus hides storage-pool config
(including source) from identities that cannot edit the pool, so do not
add edit permissions to the mTLS display identity to obtain it.

Directory verification compares a held FD with a newly opened canonical
daemon-visible pool directory, including Linux's unique mount ID, and rejects
symbolic links or canonical path fallback. An external source must still
match the same ext4 directory inode and device independently. A bind at the
same path or a lazily detached held FD is not a current mount. The component
has no HTTP listener, installation step or release configuration.

The executable still refuses startup. Before wiring it, qualify the separate
owner-to-sender proof and revocation transport, and prove that the selected
runner is a current exact authenticated stock allocation, not a similarly
named Incus instance. That narrower mode describes an existing allocation,
not the next allocation destination. Keep unsupported driver/filesystem layouts, empty pools and changed
allocation routes unqualified until supported by independent evidence. The
socket activation transport is qualified separately below, not stock placement.

## Owner-to-sender proof transport (composition only)

The private lease protocol uses one unnamed socketpair inherited from the
reviewed supervisor. It pins the owner's kernel peer UID and pidfd, checks
the same kernel sender credentials on every packet, and authenticates every
verdict to a fresh nonce and digest of the complete exact directory review.
Packets contain no paths, commands, credentials, file descriptors or raw
daemon data. Wrong, delayed, malformed or missing proof permanently cancels
the lease. Verified startup precedes binding the listener. Each purported
reading also needs positive proof before and after the held descriptor sample.
Owner exit, owner socket closure, canceled context and lease expiry withdraw
the loopback listener. Polling cannot keep a cached reading alive beyond its
receiver-side expiry; this is neither an admission nor a placement input.

The local loopback regression uses deliberately synthetic counters to test
authenticated response and revocation through the real reader. The hosted
Ubuntu matrix separately checks real Incus 7.0.2 with a distinct ext4 volume,
an unprivileged guest using it, and visible replacement/detach while the old
FD stays open. Its direct daemon case also exercises the same mTLS sender via
a test-local proof owner without stock credentials, including revocation when
the exact fixture guest's allocation ownership tag changes despite an intact mount.
The production
`serve-reviewed` entrypoint remains disabled pending independent authenticated
stock allocation provenance and a qualified supervisor installing this
channel; neither a manual JSON declaration nor a synthetic route test
substitutes for that owner.

The production-facing guard requires an unprivileged sender (non-root real and
effective UID/GID, no additional group membership) and its distinct root
supervisor as the actual parent and kernel-authenticated per-packet owner. The
deployment must also withhold the Incus daemon socket and privileged keys.
The TLS fixture uses same-process test composition and does not by itself
qualify production privilege separation. An actual subprocess test exercises
the inherited Unix socket and peer-PID checks; the disposable hosted direct case
adds a strictly non-root child proving the separate-UID lease constructor, not
an installed supervisor or end-to-end stock routing.

## Packaged socket-activation observer (disposable qualification)

A second narrow local owner transport can handle the packaged systemd listener
without treating its PID 1 peer credential as the Incus writer. Its supervisor
must independently select the live Incus service MainPID and reviewed
executable digest. An original pidfd, shared kernel root/namespace and fixed
root-owned listener inode fence that selection. On each newly connected Unix
stream the observer requires that the listener belongs to PID 1, then enables
both `SO_PASSCRED` and `SO_PASSPIDFD` before it sends any HTTP request. On Linux
these options must be set after unnamed connect: prior activation would bind
an abstract client address, which Incus does not treat as its local API.
No host, socket, or systemd service is discovered from a browser, API reply,
or caller-selected URL at runtime.

Every positive-length receive, including fragments of the same kernel write,
must carry both kernel SCM_CREDENTIALS and SCM_PIDFD for the original live
root Incus writer before any bytes can reach the HTTP parser. Linux v6.12
`net/unix/af_unix.c:unix_stream_read_generic` does not join differently
credentialed writers on this path; `include/net/scm.h:scm_pidfd_recv` creates
the receive-side descriptor from that same skb writer. A missing, mixed,
truncated, queued-before-proof, stale, or changed writer closes the connection;
there is no plain-read, PID 1, asserted server_pid, or version-only fallback.
The hosted packaged fixture exercises actual fresh activated Unix sockets and
the ext4 reader/sender composition. This does not supply independently
verified stock GARM allocation provenance or enable the installed sender.

## Offline file export (not a service installer)

`docker build --target runner-disk-telemetry-artifact --output type=local,dest=./runner-disk-artifact .`
exports only a static, non-launching `capacity-runner-disk-telemetry` file.
This target supplies no credentials, default run command, service definition
or automatic network route, and is not a dependency of the gateway or current
stock install. Building it does not authorize a production rollout. An
approved root custody supervisor and an independently authenticated stock
allocation are still required before enabling the installed sender; do not
work around this by calling the test fixture or interpreting owner/file
configuration as stock evidence.

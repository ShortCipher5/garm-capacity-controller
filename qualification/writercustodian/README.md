# Disposable writer-custodian rehearsal

Run from an already reviewed checkout, as an ordinary unprivileged local user:

```sh
./qualification/writercustodian/run.sh
```

Requires Linux with merged `/usr`, a local matching Go toolchain and C compiler,
already cached pinned Go dependencies, rootless user/network namespaces, and
bubblewrap. It does not use Docker, privileged host mode, a remote address,
a production configuration, existing keys or any CLI argument. If the
namespace checks cannot be established, it stops; there is no unsandboxed
fallback. The build uses the current checkout, not downloaded binaries.
The test starts a fresh network namespace containing only loopback, then a
private filesystem root with read-only fixture binaries/system libraries and
an ephemeral `/run`. It generates and deletes its own synthetic identities
and state. Standard output is one result record; progress is on standard error.

The harness exercises the real `capacity-writer-custodian`,
`capacity-managed-writer`, `garm-journal-init`, and `garm-journal-archive`
executables. The controller and custodian use distinct directories, process
invocations and mutually authenticated TLS roles. Both processes run as
synthetic root inside the same disposable namespace; filesystem directories do
**not** simulate different administrative domains. The two journal states are
committed through SQLite in the fixture. A synthetic already-rejected event
creates the second checkpoint without involving stock GARM.

1. Observe exact local checkpoint 1, initialize its matching independent
   custodian head, then verify the challenge-bound read using only the
   enrolled reader; a CA-valid different reader and wrong server SPKI fail.
2. Prepare the exact successor, kill the custodian reader, and restart it on
   the original store. The real managed writer refuses while the custodian is
   unavailable and again while the original advance remains held. An attempt
   to commit a different request fails and does not clear the hold.
3. Complete the reviewed original with a closed output sink. No success
   output is accepted as evidence; a separate fresh inspect command must
   recover the exact known original receipt and the persisted successor.
4. With the original controller journal restored at its original inode and
   its original locally valid configuration, require the real managed writer
   to refuse the newer independent epoch. Require the journal bytes to remain
   unchanged. Restore the exact successor with its own matching checkpoint;
   the authenticated read permits that checkpoint, but no stock topology is
   present and the writer still must not expose a listener. In-place byte
   restoration in this fixture is **not** an operator procedure.

This rehearsal does not exercise a kill inside SQLite COMMIT, demonstrate
fsync after real host power loss, run an installed stock GARM write, prove a
continuous lease, validate a protected positive stock startup, or establish
exclusive write authority. Custodian receipts are only for custodian advances.
Before deployment, independently qualify the custodian on the approved
separate administrative, credential and backup/restore domain, show a
controller restore cannot restore that domain, and repeat the held/stale
refusals against the exact disposable installed topology. Keep production
writes off pending separate stock mutation and late-request completion proof.

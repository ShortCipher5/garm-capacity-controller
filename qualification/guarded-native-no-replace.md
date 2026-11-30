# Guarded native CREATE: next no-replace boundary

The terminal witness records what the sealed original owner observed and the
central ledger committed. Incus task resources contain **names**, so neither a
successful task nor the current instance UUID proves the incarnation returned by
that task. Recording the witness deliberately leaves the owner's dispatch unknown.

## Shortest implementation target

1. Start a fresh, dedicated owner-and-Incus capsule or test VM. Reuse
   `nativedomain.StartFresh` for its strict never-adopt semantics, private native
   socket, pinned daemon PID/peer, and root-owned directory; retain the existing
   cgroup/storage enforcement readbacks. Do not admit a pre-existing project or
   mount the socket into a job, proxy, SSH helper or second service. The host
   controller can reach only the protected owner RPC, not the native socket.
2. Bind the launch generation to an independent monotonically enrolled epoch,
   not the SQLite UUID or a copied owner key. The authority must reject a second
   owner generation, stale rollback and out-of-order handoff; a lock in the
   same owner state is useful to prevent accidents but cannot prove uniqueness.
   Reserve each exact name and canonical claim/body in that epoch before native
   dispatch. Allow exactly one CREATE on it; do not expose rename, restore,
   migrate, delete, raw proxy, or credential administration in the same phase.
3. Authorize one narrow observation route. Before any mutation, attest actual
   selected daemon identity and the live writer fence, then positively verify
   that the name has never been occupied in the enrolled empty generation.
   Persist original CREATE acceptance and relevant native operation event/ID.
   While the same no-replace fence still holds, require matching exact success
   and exact completed instance UUID, generation and prepared config. Commit
   the verified association before moving the individual dispatch out of
   unknown. Any listener, namespace, journal, identity or clock contradiction
   stays unknown.
4. Prove negative cases against the installed disposable topology. Try bypass
   from non-owner identities, sidecars, build jobs, network and second writer.
   Pause around final acceptance, lose the original reply, restart services,
   test late requests on established connections and restore a stale snapshot.
   Revoke/drain the predecessor before a successor can use the epoch; do not
   interpret a stale observation or empty inventory as terminal completion.

Host root or hypervisor can impersonate a service, mount its socket or restore
its environment. Treat both as explicitly trusted and fenced by an independent
break-glass policy; using privileged maintenance invalidates the enrollment and
requires requalification. A root-owned path, advisory lock, certificate
revocation, or network listener scan alone does not enforce this boundary.

# Fresh native capsule construction

The installed owner command explicitly opts into this construction through
the [capsule service](capsule-owner-service.md). Host qualification remains
separate.

1. `nativecapsule.StartWithArtifacts` pins the vendor nspawn binary and dedicated launcher,
   probes systemd 257 through the descriptor-sanitizing helper, pins a supplied
   raw image and reserves a never-reused UID/GID range. It creates an exclusive
   bootstrap socket and child cgroup and uses clone3 cgroup placement from birth.
2. The fixed image stage connects while PID1 remains paused. `capsulepeer`
   obtains real Unix credentials, pidfd, six held namespace FDs and namespace
   ownership; checks mapped UID/GID, initial process, private cgroup and executable.
3. `nativezfs.CreateFresh` creates the host-owned quota parent and disposable
   runtime/pool children. It initializes only the fresh runtime's ownership,
   unmounts it, then delegates through the held actual user namespace FD. No
   existing dataset is adopted. A consumed attempt cannot be retried or released.
4. `Staged.Finish` accepts that opaque birth, rechecks actual quota/GUID and paused
   identity, and fsyncs an exclusive release record before sending a single boot
   message. Lost acknowledgments or failed execution leave the attempt unknown.
5. The stage verifies actual delegated identities/quota, mounts the fixed runtime
   path and execs only the pinned Incus daemon. Its acknowledgment means only
   `native_exec_pending`, not successful readiness.
6. `Running` is returned only after the same held PID1 accepts its private Unix
   socket as the mapped UID/GID with the expected native executable and unchanged
   namespace/map/cgroup identity. Requests recheck live host quota and parent
   limits. Client claims share a one-use latch across copied values.

## Qualification and lifetime

The [Tier 1 isolation design](native-isolation-construction.md) records the
trusted processes and kernel boundary. Qualify the exact installed runtime
image, daemon, patched liblxc, nspawn and ZFS combination on the dedicated
host. Confirm actual daemon and guest placement and physical retirement in the
authorized two-repository rehearsal. The journals preserve one-shot birth
and write records. The independent custodian supplies write continuity.

Closing observation descriptors does not signal processes or delete storage.
A process death, partial write, missing socket, failed readback or uncertainty
never grants new capacity. Stopping the independent owner/capsule service can
impact running jobs and is not an automatic controller recovery procedure.

Parser, protocol refusal and source tests do not exercise privileged namespaces,
ZFS mounts, device ioctl isolation, or real Incus startup in this environment.

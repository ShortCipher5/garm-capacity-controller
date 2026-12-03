# Original-incarnation fence: absence → CREATE → first held observation

Status: offline boundary analysis and implementation contract. No runtime
activation, no positive release authority. Follow-up to #616.

## The problem

Stock Incus 6.0.4 answers CREATE with an operation ID and a **name-only**
resource URI (`parseOperation` in `internal/nativeapi/operation_linux.go`
accepts only `/1.0/instances/<name>`). No authenticated physical UUID exists in
any operation receipt. Two later reads can therefore agree on the wrong
instance if a same-name replacement or restore lands before the first read:
every subsequent check would consistently describe the replacement.

## The interval and its fence

The protected native owner (`internal/nativecontrol` executionOwner over a
fresh private `nativedomain` daemon) drives one in-memory execution chain
through the whole interval:

1. **Confirmed absence.** `ObserveAbsent` requires an exact not-found answer
   for the compiled name from the private domain immediately before CREATE.
   Absence is never inferred from a listing, an empty result or an error.
2. **CREATE.** The daemon's own name uniqueness makes the submit succeed only
   because the name did not exist. The submitted body is the exact compiled
   spec, including the per-attempt `user.user-data` bootstrap payload.
3. **First held observation.** The terminal read requires full compiled-spec
   equality — config (including that per-attempt payload), devices, base-image
   fingerprint, stopped state — and captures `volatile.uuid`. The stopped
   quota brackets the root-read ZFS dataset GUID between two such reads.
4. **START and held incarnation.** START re-verifies the stopped quota
   (UUID, dataset, GUID) immediately before submit. After START,
   `ObserveGuestIncarnation` holds the PID/cgroup identity via kernel objects
   and reads the root-disk generation on **both** sides of that held
   observation; the identity endpoint re-verifies the running storage identity
   (UUID, dataset path, GUID, bytes) live before minting the versioned receipt.

Within the documented trust model — root and the pinned Incus binary are
trusted, the daemon is freshly born with an empty database, its socket lives in
a root-owned private directory, and no other client is ever given its
transport — a competing replacement or restore inside the interval requires a
writer the model already excludes. The fence makes each step's evidence
explicit and refuses on any inconsistency.

## The residual gap, named precisely

The fence cannot demonstrate exclusion **to the ledger** against a writer
inside the trusted boundary (root or a holder of the private socket) who
replaces the instance with a byte-identical config between CREATE-success and
the first held read: that replacement's UUID becomes the first observed UUID
and every later check agrees on it.

- **Missing fact:** an authenticated CREATE-to-physical-UUID receipt — a
  daemon-issued binding between the accepted CREATE operation and the
  `volatile.uuid` it assigned, verifiable without trusting a later read.
- **Component that must supply it:** the pinned Incus daemon (an operation
  receipt or instance-creation attestation carrying the assigned UUID), or the
  owner via a client-supplied instance UUID in the CREATE body **if** the
  pinned daemon provably accepts and preserves a caller-supplied
  `volatile.uuid` — unverified against Incus 6.0.4 today.
- **Smallest acceptable design change:** qualify one of those two against the
  pinned daemon in the disposable lane; until one exists, the owner attests
  the fence above and positive authority (slot release) stays disabled.

A name, tag, later read, timestamp or fixture is not a substitute, and none is
used. The versioned identity receipt binds the exact CREATE/START operation
IDs, physical UUID, generation, owner/project scope, held-process attestation
and rechecked storage identity; it does not claim more than this fence proves.

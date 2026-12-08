# Native Debian prestate stage (not an installer)

This directory contains one lock-coupled, descriptor-only prestate check and an
exactly pinned Debian 1.22.22 source patch to provide the guarded entry seam.
It never invokes dpkg, enables a route, unpacks a package, or grants any
permission to continue mutation. A build with `GARM_BRIDGE_PRESTATE_STAGE`
refuses generic CLI use before config/hooks and refuses generic native database
and trigger opens, including reads.
No production binary or enabling instructions are supplied.

The native handoff requires the launcher's exact reviewed archive size and
SHA-256, and borrows only a fully sealed, non-executable, anonymous read-only
descriptor. It applies the same fixed 64 MiB limit and exact seal set as the Go
package review, hashes with positional reads under both retained locks and
the monotonic boot deadline, and refuses to call the continuation on any
mismatch. It does not search a package path, reopen or close the borrowed
descriptor, or change its offset. The fixture receives the same descriptor;
the guard checks its identity again before releasing either lock. This
validates custody of approved bytes, not Debian format, script/trigger
closure, or the effect of installing them.

On Linux, the guard uses the exact whole-file traditional POSIX write locks
used by the pinned dpkg source. The future dedicated caller must provide
protected, independently pinned target descriptors and run with no earlier
same-process alias lock ownership. The native db and trigger lock descriptors
are checked against their named inodes. The guard retains both on success and
leaves no package-state effects; it closes only a proved distinct status fd,
never a lock alias. The independently reviewed raw SHA-256 of native status
must match completely, with no updates or deferred trigger queue and a fresh
monotonic boot-time bound. Nonzero return means refuse; uncertain unlock
requires terminating the dedicated owner rather than proceeding.

The stage's fixture creates only synthetic paths and checks that a distinct
process sees exclusion on both locks, that trigger-lock contention unwinds
the database lock, and that changed status, pending updates/deferred triggers,
an expired boot deadline, or replaced lock identity refuse. The source
staging check verifies the official Debian tar's exact SHA-256, applies the
patch with no fuzz, compiles the patched translation units with a clearly
synthetic configuration, and links only the descriptor-adoption and denial
sections into a guard fixture. The exact patched native db and trigger slots
borrow the originally held descriptors while one compile-time, nonmutating
callback runs. Nested custody and use from a different PID refuse; a separate
process sees both original locks inside the callback, and both are released
after a normal return or refusal. The fixture also gives it sealed synthetic
bytes rather than a real package, rejects a wrong digest/size, unsealed or
writable descriptors and a native lock alias, and detects even a same-content
replacement descriptor at handoff return. The fixture invokes only the stage-abort
branches of the generic source APIs, demonstrating no generic lock create,
config recovery or trigger discovery can substitute for adoption. Run
`sh check-fixture.sh /path/to/dpkg_1.22.22.tar.xz` from this directory or any
working directory. The script does not fetch dependencies, link a Debian
package manager, or invoke any package or host commands. A candidate release
would independently authenticate the Debian source and its provenance; the
pinned bytes here are for a source review, not a release authorization.

Still required before a write path exists:

- The specialized fixed-install entry must call the guarded seam before any
  external or dpkg write. Upstream `modstatdb_can_lock` creates/truncates paths
  before its native locks, `modstatdb_open` performs update recovery and
  trigger incorporation, and generic CLI hooks can run before that entry.
  Do not lift either staged denial without a reviewed replacement.
- The protected launcher must supply the signed exact archive and prestate,
  independently confined runtime/loader/scripts, and a fresh boot deadline.
  The guard measures raw bytes bound by the existing authenticated witness;
  it does not parse Debian package ownership or trust itself to mint approval.
- The native writer must adopt and retain the same owned lock descriptors and
  dismantle the standard independent trigger-lock path safely, with no
  close-and-reopen window or asynchronous unrelated trigger processing.
  The guarded archive path must enforce the exact action, target, and reviewed
  script/runtime/trigger closure. Any possible effect remains held.
- The final static launcher and pinned native engine need a reproducible
  reviewed build and independent isolated installed qualification. A compiled
  object, Linux synthetic contention test, and offline asset inventory are not
  equivalent to installed qualification.

## Native trigger quarantine in the staged build

The staged source now terminates before generic trigger activation, pending
and awaiter state recording, file-interest persistence or control-file
interest changes, deferred-trigger incorporation/recovery, and deferred
enqueue/run. These are separate deny points: not running deferred scripts
alone would still allow status changes and queue or registry writes. The
synthetic callback exercises representative entry points while the parent
retains the original database and trigger locks; the fixture checks that
the aborting child cannot replace that custody.

This is not a zero-trigger approval. There is no permitted mutating
continuation, and a future installer must establish exact file/explicit
trigger eligibility before its first possible effect or use a reviewed
descriptor-scoped trigger adapter. Package payload writes, durable database
transitions/recovery, loader/executable confinement, and maintainer-script
effects still need independent enforcement. A refusal after any possible
effect is an ambiguous hold, not proof of rollback or permission to retry.

## Production architecture decision

A generic dpkg continuation cannot safely inherit these two slots unchanged.
`trigdef_update_start` may independently open/create/truncate the lock, registers
a per-call cleanup that unlocks it, and reopens the deferred queue by name.
`trig_incorporate` runs not only at database open but around script execution;
`modstatdb_shutdown` checkpoints and releases via the generic cleanup stack.
Merely setting the lock file descriptors does not move those side effects
under the caller's policy. The stage therefore forbids all those generic
entry points instead of substituting borrowed lock data into stock flow.

Recommended if automatic install is required: maintain a fixed, versioned
Debian engine patch with descriptor-scoped journal/trigger adapters and an
explicit reviewed trigger effect graph; adopt the observed original descriptors
through all durable transitions. A more limited supported image could instead
declare and independently verify **zero eligible activations**, with a native
guard at every trigger-enqueue path that denies exceptions, plus pinned script
runtime and explicit package journal integration. That is not the same as
ignoring triggers, and requires proof that the exact Debian binary package
and image meet the profile. If not maintaining either profile, keep dependency
installation outside GARM and use ordinary onboarding of prepared targets;
do not expose a generic dpkg fallback as safe automatic onboarding.

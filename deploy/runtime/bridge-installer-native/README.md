# Native Debian prestate stage (not an installer)

This directory contains one lock-coupled, descriptor-only prestate check and an
exactly pinned Debian 1.22.22 source patch to provide the guarded entry seam.
It never invokes dpkg, enables a route, unpacks a package, or grants any
permission to continue mutation. A build with `GARM_BRIDGE_PRESTATE_STAGE`
refuses generic CLI use before config/hooks and refuses native write opens.
No production binary or enabling instructions are supplied.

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
synthetic configuration, and builds only the guard fixture. Run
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

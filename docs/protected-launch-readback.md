# Protected listener launch-intent readback (not enabled)

This slice builds on the verified capsule work and protected PID1 launch
intent. Only the native owning client can read the fixed private artifact from
its original held guest kernel handle. It uses the held PID/cgroup and
boot/start epoch, a kernel guest-root ownership map, and a bounded
no-symlink/no-mount-crossing descriptor-relative traversal. It checks the
original root mount, descriptor and readable canonical regular file again
after reading. Name, untrusted path, instance config, a raw PID and a
replacement filesystem cannot substitute for that handle.

The opaque, short-lived local read proves that protected PID1 had written
the pre-spawn intent in the observed guest. The local ledger corroboration
requires the immutable original GARM numeric registration, the verified
manifest hash, exact native incarnation, successful START and ready ledger
epoch, all from existing canonical history. It neither asserts exec success
or job acceptance nor authorizes storage, capacity, retirement or publication.

There is no network endpoint or new privilege. The installed owner process
and the controller ledger do not exchange these process-local handles; the
verified cross-process join is a separate integration requirement. The
current read must prove that existing procfs permissions, statx/openat2
support, the guest-root UID/GID mapping, and the protected journal's path on
the guest root mount all work on a disposable owned capsule. If any check
cannot be proved (including permission to access the retained guest's procfs
root), return unavailable. Do not elevate, bypass the dedicated mount or
substitute a name-routed file read. Local descriptor and identity-matching tests are
not real Incus/permissions qualification.

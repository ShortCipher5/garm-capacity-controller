# Incus 7.0.2 private native owner: stopped-quota compatibility diagnostic

This experiment is separate from the named-project mTLS reader and its original
operation evidence. The experimental workflow uses the pinned 7.0.2 installer,
then stops the package daemon and starts a different root-owned private Unix
daemon in a fresh state directory, without a TCP listener. A temporary
file-backed ZFS pool and a profile-less, NIC-less stopped container in the
default project are created solely to scope the observations. The guest is
never started. No secrets or live infrastructure are used.

The probe checks the private socket's root daemon peer, reports actual Incus,
LXC and OpenZFS versions, and checks exact stopped instance identity/config,
default-project container volume and the physical dataset mapping. Stable
GUIDs and a positive exact filesystem quota are required. A root device
“size”, an isolated `refquota`, or a dir-backed volume is not equivalent to
the physical quota expected by the existing owner. A missing hosted kernel
ZFS module leaves this experiment blocked rather than inferring compatibility.

Even a passing run does not qualify 7.0.2 for writes. Protected fresh-birth
artifact/capsule pinning, exact LXC/cgroup and boot enforcement, egress,
exclusive durable lifecycle operations, and physical reclamation remain
separate qualifications. No compatibility gate or production setting changes.

The hosted workflow also compiles the repository's native API reader and uses it
directly through the private socket. Its root, stopped-container, pool and volume
parsers must match the fixture; the production identity validator must still
reject 7.0.2. The independent ZFS observations remain part of the same run.

The 154a51a run measured LXC 7.0.0, OpenZFS userspace 2.2.2-0ubuntu9.5
and kernel module 2.4.1-1ubuntu5.1. The protected capsule's fresh-birth
`nativezfs.CreateFresh` runs the pinned helper's `zfs version` and rejects
anything other than the exact 2.2.6 userspace/2.2.6 kernel output before calling
the provisioner. The sealed artifact manifest independently pins ZFS 2.2.6 and
Incus 6.0.4, and the runtime cache reader pins OpenZFS's module version. A
successful stopped quota observation does not relax any of those checks.

The next smallest protected qualification is a separate disposable fixture
with an explicit candidate kernel/userspace pair. It must exercise a real
paused child user namespace and fresh delegated bounded ZFS subtree, including
namespace-checked host/inner property readback, in-namespace legacy mount and
cleanup, and fail closed on an incorrect peer namespace or version. Do not use
the standard host's root-only loop-pool readback as a substitute for this.

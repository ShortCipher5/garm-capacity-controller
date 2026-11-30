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

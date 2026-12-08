# Tier 1 native isolation on a dedicated host

The guarded owner serves one dedicated Debian Linux host or VM, one fresh Incus
capsule, and one dedicated ZFS pool. Two authorized repositories can share the
same fixed-group cap through the canonical writer. Host administration, the
Debian kernel and system manager, and the reviewed host executable and loader
dependencies are trusted. Keep unrelated privileged services and other native
automation off this host. Runner guests and jobs, the remote gateway and
allocator, and other unprivileged processes are outside the control domain. The
design assumes trusted host root throughout the capsule lifetime.

## Processes and kernel enforcement

- The independently managed `capacity-native-domain` service is the only
  normal host-side writer. It pins the host `systemd-nspawn`, capsule launcher,
  and bounded ZFS, zpool, IP and nft helpers and tools. Those binaries, their
  Debian loader and libraries, and the local system manager are part of the
  reviewed host OS. Child commands use fixed arguments, executable descriptors
  when pinned, and a scrubbed environment. The host helpers expose only their
  fixed recipe to the owner. The remote writer and gateway use distinct mTLS
  roles and have no native administrative socket or device access.
- The launch helper starts nspawn inside the prepared cgroup from birth. The
  trusted owner opens the pinned runtime through a read-only loop mount before
  installing the device restrictions. It matches the mounted ext4 tree and ELF
  dependency closure to the independently reviewed manifest, including the
  stage, Incus, patched liblxc, ZFS and quota tools, and daemon helpers such as
  dnsmasq. The exact runtime remains read-only, nodev and nosuid. The startup
  check verifies the running daemon's executable mappings against that mount
  and rejects executable overlays. nspawn's mount and Unix export tunnels
  use an owner-only bounded tmpfs private to the systemd unit. The owner
  requires the actual tunnel mounts and an empty Unix export directory.
  [systemd-nspawn 257](https://www.freedesktop.org/software/systemd/man/257/systemd-nspawn.html)
- Stage PID 1 becomes the pinned Incus daemon inside fresh user, process,
  mount and network namespaces with a reserved non-host UID/GID range. The
  runtime dataset and its Incus state directory are mode 0700 under the
  daemon's mapped root. The pathname admin socket is only present there.
  The trusted owner reaches it through the held daemon process and validates
  its kernel peer and mount continuity. Guest roots use distinct mappings and
  cannot traverse those directories. The control protocol accepts no external
  Incus listener, and the network namespace check allows only bridge DNS.
  [Incus 6.0.4 local endpoint](https://github.com/lxc/incus/blob/v6.0.4/internal/server/endpoints/local.go)
- OpenZFS delegates only the fresh budgeted dataset tree into the held user
  namespace. The owner retains the parent quota and checks the pool, load,
  dataset and delegation identities. The device cgroup program constrains
  access to the approved character devices. A second pinned program denies
  ZFS control access to every guest descendant from birth. Jobs receive
  neither a ZFS administration path nor the admin socket.
  [OpenZFS 2.2.6 zone interface](https://github.com/openzfs/zfs/blob/zfs-2.2.6/man/man8/zfs-zone.8),
  [Linux 6.12 cgroup BPF](https://github.com/torvalds/linux/blob/v6.12/kernel/bpf/cgroup.c)

The owner binds the real machine and boot, held daemon peer, fixed policy,
storage and device boundary, and approved runtime to a startup record. It
binds that record to the one in-memory owner generation. Before physical
runner operations, the native API checks the live startup boundary and the
owner requires an independent authenticated custody spend for the exact
operation. The persisted startup record provides audit evidence. Recovery
uses the original operation and allocation records. Loss or mismatch leaves
the charge held.

Separate host qualification must exercise the installed kernel, systemd,
Incus and OpenZFS combination, including confinement of an actual guest.
See [the installed owner configuration](capsule-owner-service.md) and
[the shared-cap rehearsal](shared-cap-acceptance.md).

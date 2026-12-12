//go:build linux

package nativedomain

import (
	"errors"

	"golang.org/x/sys/unix"
)

const DirEgressAttachmentHold = "independent_egress_attachment_unavailable"

var ErrDirEgressAttachment = errors.New("guarded dir launcher has no independently owned pre-START egress attachment")

// DirEgressPreflight describes the bundled launcher. The namespace identities
// are a diagnostic read of the executing thread, never lifetime evidence or
// authorization to launch an instance.
type DirEgressPreflight struct {
	ExclusivePathReady bool   `json:"exclusive_path_ready"`
	Transport          string `json:"transport"`
	NamespaceHandoff   string `json:"namespace_handoff"`
	HoldReason         string `json:"hold_reason"`
	LauncherNetworkNS  uint64 `json:"launcher_network_namespace_inode,omitempty"`
	LauncherUserNS     uint64 `json:"launcher_user_namespace_inode,omitempty"`
	NetworkOwnerUserNS uint64 `json:"network_owner_user_namespace_inode,omitempty"`
}

// InspectDirEgress reports why StartFreshPinned cannot commission egress.
// The dir launcher inherits its parent's network and user namespaces. The
// compiled guest has an Incus-managed bridged NIC. Neither entry point accepts
// or retains an authority-owned pre-exec attachment. Additional namespace
// isolation around the service or a configured signer cannot hand it one.
func InspectDirEgress() DirEgressPreflight {
	report := DirEgressPreflight{
		Transport:        "incus_managed_bridge",
		NamespaceHandoff: "inherits_launcher_namespaces",
		HoldReason:       DirEgressAttachmentHold,
	}
	if inode, err := namespaceInode("/proc/thread-self/ns/user"); err == nil {
		report.LauncherUserNS = inode
	}
	fd, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return report
	}
	defer unix.Close(fd)
	var netStat unix.Stat_t
	if unix.Fstat(fd, &netStat) == nil {
		report.LauncherNetworkNS = netStat.Ino
	}
	owner, err := unix.IoctlRetInt(fd, unix.NS_GET_USERNS)
	if err != nil {
		return report
	}
	defer unix.Close(owner)
	var userStat unix.Stat_t
	if unix.Fstat(owner, &userStat) == nil {
		report.NetworkOwnerUserNS = userStat.Ino
	}
	return report
}

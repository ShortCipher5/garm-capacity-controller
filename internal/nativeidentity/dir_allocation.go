package nativeidentity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// The directory backend has its own wire identity. ZFS records retain their
// existing byte representation and cannot be used as directory evidence.
const DirAllocationVersion = "garm-native-dir-allocation/v1"
const DirStagedAllocationVersion = "garm-native-dir-staged-allocation/v2"
const DirStorageBackend = "dir"
const DirIncusVersion = "7.0.2"
const DirCapsuleLayout = "paused-capsule-pool/v1"
const DirCapsulePoolSource = "/var/lib/garm-dir-capsule/pool"
const DirCapsuleBridge = "garmintake0"

var dirLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
var dirKernelRelease = regexp.MustCompile(`^6\.12\.[A-Za-z0-9][A-Za-z0-9._+\-]{0,57}$`)
var dirDMUUID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$`)
var dirRunnerName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$`)

// DirDeviceMapper identifies an optional exclusive dm-linear target layered
// over the enrolled loop device for an anonymous/encapsulated ext4 allocation.
type DirDeviceMapper struct {
	Name          string `json:"name"`
	UUID          string `json:"uuid"`
	DeviceMajor   uint32 `json:"device_major"`
	DeviceMinor   uint32 `json:"device_minor"`
	DiskSequence  uint64 `json:"disk_sequence"`
	LinearSectors uint64 `json:"linear_sectors"`
}

func (m DirDeviceMapper) Present() bool {
	return m != (DirDeviceMapper{})
}

func (m DirDeviceMapper) Valid() bool {
	return dirLabel.MatchString(m.Name) && dirDMUUID.MatchString(m.UUID) &&
		m.DeviceMajor != 0 && m.DeviceMajor != 7 && m.DiskSequence != 0 && m.LinearSectors > 0
}

// DirMount identifies a directory on one mount in a pinned boot and mount
// namespace. MountID is the boot-unique statx ID, never the mountinfo row ID.
type DirMount struct {
	MountID     uint64 `json:"mount_id"`
	Inode       uint64 `json:"inode"`
	DeviceMajor uint32 `json:"device_major"`
	DeviceMinor uint32 `json:"device_minor"`
}

func (m DirMount) Valid() bool { return m.MountID != 0 && m.Inode != 0 && m.DeviceMajor != 0 }

// DirAllocation binds one already enrolled private filesystem to its stock
// route and original guarded request. This is data, not enrollment, a grant or
// an observation of a currently attached Incus pool.
type DirAllocation struct {
	Version             string          `json:"version"`
	StorageBackend      string          `json:"storage_backend"`
	ID                  string          `json:"allocation_id"`
	RequestKey          string          `json:"request_key"`
	Controller          string          `json:"controller"`
	RepositoryID        string          `json:"repository_id"`
	GroupID             string          `json:"group_id"`
	Host                string          `json:"host"`
	GARMPoolID          string          `json:"garm_pool_id"`
	NativeProject       string          `json:"native_project"`
	NativePool          string          `json:"native_pool"`
	NativeServerKey     string          `json:"native_server_key"`
	NativeOrigin        string          `json:"native_origin"`
	NativeScope         string          `json:"native_scope"`
	DomainID            string          `json:"domain_id"`
	PolicyDigest        string          `json:"policy_digest"`
	OwnerIncarnation    string          `json:"owner_incarnation"`
	OwnerScopeSHA256    string          `json:"owner_scope_sha256"`
	BootID              string          `json:"boot_id"`
	KernelRelease       string          `json:"kernel_release"`
	MountNamespaceInode uint64          `json:"mount_namespace_inode"`
	BackingDirectory    DirMount        `json:"backing_directory"`
	BackingFile         DirMount        `json:"backing_file"`
	SourceDirectory     DirMount        `json:"source_directory"`
	LoopIndex           uint32          `json:"loop_index"`
	DiskSequence        uint64          `json:"disk_sequence"`
	DeviceMapper        DirDeviceMapper `json:"device_mapper,omitzero"`
	FilesystemUUID      string          `json:"filesystem_uuid"`
	AllocatedBytes      uint64          `json:"allocated_bytes"`
	StorageLayout       string          `json:"storage_layout,omitempty"`
}

func dirDigest(s string) bool { return validHash(s) && s != strings.Repeat("0", 64) }
func dirUUID(s string) bool {
	return validOperationID(s) && s != "00000000-0000-0000-0000-000000000000"
}

func (a DirAllocation) Valid() bool {
	sourceMatches := a.SourceDirectory.DeviceMajor == 7 && a.SourceDirectory.DeviceMinor == a.LoopIndex
	if a.DeviceMapper.Present() {
		dm := a.DeviceMapper
		sourceMatches = dm.Valid() && dm.LinearSectors == a.AllocatedBytes/512 &&
			a.SourceDirectory.DeviceMajor == dm.DeviceMajor && a.SourceDirectory.DeviceMinor == dm.DeviceMinor &&
			(a.BackingFile.DeviceMajor != dm.DeviceMajor || a.BackingFile.DeviceMinor != dm.DeviceMinor)
	}
	return (a.Version == DirAllocationVersion || a.Staged()) &&
		(a.StorageLayout == "" || (a.Staged() && a.StorageLayout == DirCapsuleLayout)) && a.StorageBackend == DirStorageBackend && dirDigest(a.ID) && dirDigest(a.RequestKey) &&
		dirUUID(a.RepositoryID) && dirUUID(a.GroupID) && dirUUID(a.GARMPoolID) && dirLabel.MatchString(a.Host) && dirLabel.MatchString(a.Controller) &&
		dirLabel.MatchString(a.NativeProject) && dirLabel.MatchString(a.NativePool) &&
		dirDigest(a.NativeServerKey) && dirDigest(a.NativeOrigin) && dirDigest(a.NativeScope) &&
		dirDigest(a.DomainID) && dirDigest(a.PolicyDigest) && dirDigest(a.OwnerIncarnation) && dirDigest(a.OwnerScopeSHA256) &&
		dirUUID(a.BootID) && dirKernelRelease.MatchString(a.KernelRelease) &&
		a.MountNamespaceInode != 0 && a.BackingDirectory.Valid() && a.BackingFile.Valid() && a.SourceDirectory.Valid() &&
		a.BackingDirectory.MountID == a.BackingFile.MountID && a.BackingDirectory.DeviceMajor == a.BackingFile.DeviceMajor &&
		a.BackingDirectory.DeviceMinor == a.BackingFile.DeviceMinor && a.BackingDirectory.Inode != a.BackingFile.Inode &&
		a.BackingFile.DeviceMajor != 7 && a.SourceDirectory.MountID != a.BackingFile.MountID &&
		sourceMatches &&
		a.DiskSequence != 0 && dirUUID(a.FilesystemUUID) && a.AllocatedBytes >= 1<<20 && a.AllocatedBytes <= 1<<50 && a.AllocatedBytes%4096 == 0
}

// Staged identifies an allocation whose permanent custody key is assigned
// before stock GARM names an instance. The writer binds its reservation later.
func (a DirAllocation) Staged() bool {
	return a.Version == DirStagedAllocationVersion && a.RequestKey == a.ID && dirDigest(a.ID)
}

// RunnerRoot is relative to the host's original, retained ext4 mount.
func (a DirAllocation) RunnerRoot(name string) string {
	if !dirRunnerName.MatchString(name) {
		return ""
	}
	if a.StorageLayout == DirCapsuleLayout {
		return path.Join("pool", "containers", name, "rootfs")
	}
	return path.Join("containers", name, "rootfs")
}

func (a DirAllocation) Digest() string {
	if !a.Valid() {
		return ""
	}
	return dirCommitment(a.Version, a)
}

// DirStockRegistration binds the one-time GARM-created runner identity.
type DirStockRegistration struct {
	AllocationSHA256 string `json:"allocation_sha256"`
	RunnerName       string `json:"runner_name"`
	RunnerID         int64  `json:"runner_id"`
}

func (r DirStockRegistration) Valid() bool {
	return dirDigest(r.AllocationSHA256) && dirRunnerName.MatchString(r.RunnerName) && r.RunnerID > 0
}

// DirPreStart is the immutable CREATE result kept before a START may be
// issued. Subsequent observations must match the original resource and root.
type DirPreStart struct {
	Allocation      DirAllocation `json:"allocation"`
	ParentClaim     string        `json:"parent_claim"`
	CreateClaim     string        `json:"create_claim"`
	CreateOperation string        `json:"create_operation"`
	ResourceID      string        `json:"resource_id"`
	Root            DirMount      `json:"root"`
	NativeName      string        `json:"native_name,omitempty"`
}

func (p DirPreStart) Valid() bool {
	a := p.Allocation
	return a.Valid() && (a.Staged() && dirRunnerName.MatchString(p.NativeName) || !a.Staged() && p.NativeName == "") &&
		dirDigest(p.ParentClaim) && dirDigest(p.CreateClaim) && p.ParentClaim != p.CreateClaim &&
		dirUUID(p.CreateOperation) && dirUUID(p.ResourceID) && p.Root.Valid() && p.Root.Inode != a.SourceDirectory.Inode &&
		p.Root.MountID == a.SourceDirectory.MountID && p.Root.DeviceMajor == a.SourceDirectory.DeviceMajor && p.Root.DeviceMinor == a.SourceDirectory.DeviceMinor
}

func (p DirPreStart) Digest() string {
	if !p.Valid() {
		return ""
	}
	return dirCommitment("garm-native-dir-prestart/v1", p)
}

// DirIncarnation joins the retained pre-START storage record to the running
// process and cgroup lifetimes observed under the same owner.
type DirIncarnation struct {
	PreStart          DirPreStart `json:"pre_start"`
	StartClaim        string      `json:"start_claim"`
	StartOperation    string      `json:"start_operation"`
	RootGeneration    string      `json:"root_generation"`
	PIDNamespaceInode uint64      `json:"pid_namespace_inode"`
	CgroupInode       uint64      `json:"cgroup_inode"`
}

func (i DirIncarnation) Valid() bool {
	return i.PreStart.Valid() && dirDigest(i.StartClaim) && i.StartClaim != i.PreStart.CreateClaim &&
		dirUUID(i.StartOperation) && i.StartOperation != i.PreStart.CreateOperation &&
		dirUUID(i.RootGeneration) && i.PIDNamespaceInode != 0 && i.CgroupInode != 0
}

func (i DirIncarnation) Digest() string {
	if !i.Valid() {
		return ""
	}
	return dirCommitment("garm-native-dir-incarnation/v1", i)
}

func dirCommitment(domain string, value any) string {
	body, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	h := sha256.New()
	h.Write([]byte(domain + "\x00"))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

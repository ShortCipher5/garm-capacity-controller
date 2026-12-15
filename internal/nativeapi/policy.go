// Package nativeapi is the closed local Incus adapter for an owned fresh domain.
// Policy compilation and native success are never allocation or release proof.
package nativeapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
)

var ErrPolicy = errors.New("native policy refused")
var ErrNative = errors.New("native operation outcome unknown; retain charge")

const PolicyVersion = "garm-native-policy/v2"
const ProtectedPolicyVersion = "garm-native-policy/v3"
const EgressPolicyVersion = "garm-native-policy/v4"
const PartitionPolicyVersion = "garm-native-policy/v5"
const NativeVersion = "6.0.4"
const GuardedDirNativeVersion = nativeidentity.DirIncusVersion
const GuardedDirPolicyVersion = "garm-native-dir-policy/v1"

type PolicySpec struct {
	// A commissioned set shares a host domain and owner identity. Every
	// guarded-dir daemon is still bound to exactly one allocation and pool.
	CommissionedPoolSet bool            `json:"commissioned_pool_set,omitempty"`
	EgressDigest        string          `json:"egress_digest,omitempty"`
	Version             string          `json:"version"`
	Controller          string          `json:"controller"`
	Host                string          `json:"host"`
	DomainID            string          `json:"domain_id"`
	NativeSHA256        string          `json:"native_sha256"`
	LauncherSHA256      string          `json:"launcher_sha256"`
	ServerVersion       string          `json:"server_version"`
	Pools               map[string]Pool `json:"pools"`
}
type Pool struct {
	RequireDIRQuota bool `json:"require_dir_quota,omitempty"`
	// Optional DIR bandwidth budget within the allocated cpuset, in 10 mCPU steps.
	GuestCPU    int64  `json:"guest_cpu_millis,omitempty"`
	Flavor      string `json:"flavor"`
	Image       string `json:"image"`
	Fingerprint string `json:"fingerprint"`
	Type        string `json:"type"`
	Arch        string `json:"arch"`
	// Logical labels expected in legacy canonical plans; NOT Incus inheritance.
	ExpectedProfiles []string                       `json:"expected_profiles"`
	StoragePool      string                         `json:"storage_pool"`
	Bridge           string                         `json:"bridge"`
	ZFSDataset       string                         `json:"zfs_dataset"`
	ProtectedImage   *protectedboot.ImageDescriptor `json:"protected_image,omitempty"`
}
type Policy struct {
	spec   PolicySpec
	digest string
}

func NewPolicy(spec PolicySpec) (Policy, error) { return newPolicy(spec, false) }

// NewGuardedDirPolicy is separate from every existing ZFS policy entry
// point. It compiles one unprivileged container on the one dedicated pool.
func NewGuardedDirPolicy(spec PolicySpec) (Policy, error) { return newPolicy(spec, true) }

func newPolicy(spec PolicySpec, dir bool) (Policy, error) {
	expectedVersion := NativeVersion
	allowed := spec.Version == PolicyVersion || spec.Version == ProtectedPolicyVersion || spec.Version == EgressPolicyVersion || spec.Version == PartitionPolicyVersion
	if dir {
		expectedVersion, allowed = GuardedDirNativeVersion, spec.Version == GuardedDirPolicyVersion && (len(spec.Pools) == 1 || spec.CommissionedPoolSet && len(spec.Pools) <= 128)
	}
	if (!dir && spec.CommissionedPoolSet) || !allowed || spec.ServerVersion != expectedVersion || !label(spec.Controller) || !label(spec.Host) || !hash(spec.DomainID) || !hash(spec.NativeSHA256) || !hash(spec.LauncherSHA256) || len(spec.Pools) == 0 || len(spec.Pools) > 256 {
		return Policy{}, ErrPolicy
	}
	if spec.Version == EgressPolicyVersion || spec.Version == PartitionPolicyVersion || dir {
		if !hash(spec.EgressDigest) {
			return Policy{}, ErrPolicy
		}
	} else if spec.EgressDigest != "" {
		return Policy{}, ErrPolicy
	}
	for id, p := range spec.Pools {
		if p.RequireDIRQuota && !dir {
			return Policy{}, ErrPolicy
		}
		if p.GuestCPU != 0 && (!dir || p.GuestCPU < 10 || p.GuestCPU > 4096000 || p.GuestCPU%10 != 0) {
			return Policy{}, ErrPolicy
		}
		if dir && p.ZFSDataset != "" {
			return Policy{}, ErrPolicy
		}
		if spec.Version == ProtectedPolicyVersion || spec.Version == EgressPolicyVersion || spec.Version == PartitionPolicyVersion || dir {
			if p.ProtectedImage == nil || protectedboot.ValidateDescriptor(*p.ProtectedImage) != nil ||
				(p.ProtectedImage.Layout != nil && (!dir || p.Arch != "amd64")) {
				return Policy{}, ErrPolicy
			}
		} else if p.ProtectedImage != nil {
			return Policy{}, ErrPolicy
		}
		if !label(id) || !label(p.Flavor) || !label(p.Image) || !hash(p.Fingerprint) || p.Type != "container" || (p.Arch != "amd64" && p.Arch != "arm64") || !name(p.StoragePool) || !name(p.Bridge) || len(p.ExpectedProfiles) == 0 || len(p.ExpectedProfiles) > 16 {
			return Policy{}, ErrPolicy
		}
		seen := map[string]bool{}
		for _, v := range p.ExpectedProfiles {
			if !name(v) || seen[v] {
				return Policy{}, ErrPolicy
			}
			seen[v] = true
		}
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		return Policy{}, ErrPolicy
	}
	var copy PolicySpec
	if json.Unmarshal(raw, &copy) != nil {
		return Policy{}, ErrPolicy
	}
	sum := sha256.Sum256(raw)
	return Policy{spec: copy, digest: hex.EncodeToString(sum[:])}, nil
}

// GuardedDirGeneration retains the approved runner policy when a host rotates
// its private Incus domain. The writer verifies the resulting digest against
// the independently observed new owner epoch.
func (p Policy) GuardedDirGeneration(domain string) (Policy, error) {
	spec := p.spec
	spec.DomainID = domain
	return NewGuardedDirPolicy(spec)
}

func (p Policy) Digest() string     { return p.digest }
func (p Policy) DomainID() string   { return p.spec.DomainID }
func (p Policy) Controller() string { return p.spec.Controller }
func (p Policy) Host() string       { return p.spec.Host }

// ProtectedImage returns a detached immutable-policy descriptor, never proof
// that a live image or boot environment has been independently qualified.
func (p Policy) ProtectedImage(pool string) (protectedboot.ImageDescriptor, bool) {
	v, ok := p.spec.Pools[pool]
	if !ok || (p.spec.Version != ProtectedPolicyVersion && p.spec.Version != EgressPolicyVersion &&
		p.spec.Version != PartitionPolicyVersion && p.spec.Version != GuardedDirPolicyVersion) || v.ProtectedImage == nil {
		return protectedboot.ImageDescriptor{}, false
	}
	return protectedboot.CloneDescriptor(*v.ProtectedImage), true
}

// EnrollmentPolicy selects only the explicitly named backend for a reviewed native enrollment.
func EnrollmentPolicy(spec PolicySpec) (Policy, error) {
	if spec.Version == GuardedDirPolicyVersion {
		return NewGuardedDirPolicy(spec)
	}
	return NewPolicy(spec)
}
func (p Policy) GuardedDir() bool { return p.spec.Version == GuardedDirPolicyVersion && hash(p.digest) }
func (p Policy) Protected() bool {
	return (p.spec.Version == ProtectedPolicyVersion || p.spec.Version == EgressPolicyVersion || p.spec.Version == PartitionPolicyVersion) && hash(p.digest)
}

// Allocation must come from the canonical native envelope, not caller-selected
// free-form labels/resources. The owner verifies that envelope by fresh central
// consumption before invoking Create. This structure alone grants nothing.
type Allocation struct {
	Controller, Host, Pool, Name, RequestKey string
	CPU, RAM, Disk, Runners                  int64
	Flavor, Image, Fingerprint, Type, Arch   string
	Profiles                                 []string
}
type Prepared struct {
	body            string
	digest          string
	name            string
	pool            Pool
	allocation      Allocation
	stagedBootstrap string
	capsuleLink     bool
}

func (p Prepared) Body() []byte   { return []byte(p.body) }
func (p Prepared) Digest() string { return p.digest }
func (p Prepared) Name() string   { return p.name }

// ValidateAllocation checks only immutable template/resource compatibility. It
// does not accept bootstrap data, produce a native body, or grant execution.
// Pool registration uses this method without manufacturing a job/JIT payload.
func (p Policy) ValidateAllocation(a Allocation) error {
	pool, ok := p.spec.Pools[a.Pool]
	if !hash(p.digest) || !ok || pool.GuestCPU > a.CPU || a.Controller != p.spec.Controller || a.Host != p.spec.Host || !name(a.Name) || !hash(a.RequestKey) || a.CPU <= 0 || a.CPU%1000 != 0 || a.RAM <= 0 || a.RAM > (1<<63-1)/(1<<20) || a.Disk <= 0 || a.Disk > (1<<63-1)/(1<<20) || a.Runners != 1 || a.Flavor != pool.Flavor || a.Image != pool.Image || a.Fingerprint != pool.Fingerprint || a.Type != pool.Type || a.Arch != pool.Arch || !reflect.DeepEqual(a.Profiles, pool.ExpectedProfiles) {
		return ErrPolicy
	}
	return nil
}
func (p Policy) Compile(a Allocation, userData string) (Prepared, error) {
	if p.ValidateAllocation(a) != nil || len(userData) == 0 || len(userData) > 1<<20 || !utf8.ValidString(userData) {
		return Prepared{}, ErrPolicy
	}
	pool := p.spec.Pools[a.Pool]
	if p.spec.Version == ProtectedPolicyVersion || p.spec.Version == EgressPolicyVersion || p.spec.Version == PartitionPolicyVersion || p.spec.Version == GuardedDirPolicyVersion {
		payload, e := protectedboot.Decode([]byte(userData))
		if e != nil || payload.RunnerName != a.Name || pool.ProtectedImage == nil || !reflect.DeepEqual(payload.Image, *pool.ProtectedImage) {
			return Prepared{}, ErrPolicy
		}
	}
	config := map[string]string{
		"limits.cpu": strconv.FormatInt(a.CPU/1000, 10), "limits.memory": strconv.FormatInt(a.RAM, 10) + "MiB",
		"user.user-data": userData, "user.runner-controller-id": a.Controller, "user.runner-pool-id": a.Pool, "user.garm-capacity.reservation": a.RequestKey, "user.garm-capacity.domain": p.spec.DomainID, "user.garm-capacity.policy": p.digest,
		"boot.autostart": "false", "boot.autorestart": "false", "snapshots.schedule": "", "security.guestapi": "false",
	}
	if p.spec.Version == PartitionPolicyVersion || p.spec.Version == GuardedDirPolicyVersion {
		// Closed paths only: name validation forbids separators and raw options.
		config["raw.lxc"] = "lxc.cgroup.relative = 0\nlxc.cgroup.dir.container = guests/" + a.Name + "\nlxc.cgroup.dir.container.inner = payload\nlxc.cgroup.dir.monitor = monitors/" + a.Name + "\nlxc.cgroup.dir.monitor.pivot = monitors\n"
	}
	if pool.GuestCPU > 0 {
		config["limits.cpu.allowance"] = strconv.FormatInt(pool.GuestCPU/10, 10) + "ms/100ms"
	}
	if pool.Type == "container" {
		config["limits.memory.enforce"] = "hard"
		config["limits.memory.swap"] = "false"
		config["limits.processes"] = "4096"
		config["security.privileged"] = "false"
		config["security.nesting"] = "false"
		config["security.idmap.isolated"] = "true"
	} else {
		config["security.secureboot"] = "true"
	}
	payload := struct {
		Name         string                       `json:"name"`
		Type         string                       `json:"type"`
		Architecture string                       `json:"architecture"`
		Profiles     []string                     `json:"profiles"`
		Config       map[string]string            `json:"config"`
		Devices      map[string]map[string]string `json:"devices"`
		Source       map[string]string            `json:"source"`
		Start        bool                         `json:"start"`
	}{Name: a.Name, Type: pool.Type, Architecture: map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[pool.Arch], Profiles: []string{}, Config: config, Devices: map[string]map[string]string{
		"root": {"type": "disk", "path": "/", "pool": pool.StoragePool, "size": strconv.FormatInt(a.Disk, 10) + "MiB"},
		"eth0": {"type": "nic", "nictype": "bridged", "parent": pool.Bridge, "name": "eth0", "security.mac_filtering": "true", "security.port_isolation": "true"},
	}, Source: map[string]string{"type": "image", "fingerprint": pool.Fingerprint}, Start: false}
	if p.spec.Version == GuardedDirPolicyVersion {
		// The single-runner ext4 image is the physical size boundary.
		// Incus project quota on a directory is not the allocation limit.
		delete(payload.Devices["root"], "size")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return Prepared{}, ErrPolicy
	}
	sum := sha256.Sum256(body)
	a.Profiles = append([]string(nil), a.Profiles...)
	return Prepared{body: string(body), digest: hex.EncodeToString(sum[:]), name: a.Name, pool: pool, allocation: a}, nil
}
func hash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func name(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' && i > 0) {
			return false
		}
	}
	return true
}
func label(s string) bool {
	if len(s) == 0 || len(s) > 256 || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, c := range s {
		if c < 32 || c == 127 {
			return false
		}
	}
	return true
}

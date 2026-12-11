//go:build linux

package dircapsule

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedevice"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
)

func TestGenerationContinuityMatchesMeasuredOriginal(t *testing.T) {
	a := ownerAttachmentAllocation()
	p := dircustody.PlatformConfig{Boundary: dircustody.PlatformBoundaryName, DaemonAppArmorProfile: "garm-capsule", AppArmorProfileSHA256: strings.Repeat("a", 64), DaemonDevicePin: nativedevice.DirDaemonPinSpec{BirthID: a.DomainID, CgroupPath: "/sys/fs/cgroup/garmcapsule.slice", CgroupInode: 7, PinPath: "/sys/fs/bpf/garm-dir/pin", ProgramID: 18, LinkID: 21, ProgramSHA256: nativedevice.DirDaemonProgramSHA256()}}
	paths := remotedisktelemetry.GuardedDirPaths{BackingDirectory: "/var/lib/garm-dir-custody/backing", BackingFile: "/var/lib/garm-dir-custody/backing/a.img", SourceDirectory: "/var/lib/garm-dir-custody/mounts/a"}
	digest, err := dircustody.ComputePlatformPolicySHA256(p, a, paths)
	if err != nil {
		t.Fatal(err)
	}
	e := dircustody.HostGenerationEvidence{Epoch: 1, Platform: p, Result: dircustody.AllocationResult{Allocation: a, Paths: paths, ExclusionPolicySHA256: digest}}
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := GenerationContinuity{PublicKey: hex.EncodeToString(pub), Capsule: Config{Host: HostSpec{DaemonSlice: "garmcapsule.slice", AppArmorProfile: "garm-capsule"}}}
	pin, err := cfg.ForGeneration(e)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := cfg.ForGeneration(e)
	if err != nil || replay != pin {
		t.Fatal("enrollment pin changed on replay")
	}
	e.Result.Allocation = ownerAttachmentAllocation()
	e.Result.Allocation.ID = strings.Repeat("9", 64)
	e.Result.Allocation.RequestKey = e.Result.Allocation.ID
	if _, err = cfg.ForGeneration(e); err == nil {
		t.Fatal("foreign allocation used old exclusion evidence")
	}
	e.Epoch = 2
	e.Previous = a.Digest()
	e.Result.ExclusionPolicySHA256, err = dircustody.ComputePlatformPolicySHA256(p, e.Result.Allocation, paths)
	if err != nil {
		t.Fatal(err)
	}
	next, err := cfg.ForGeneration(e)
	if err != nil || next.LeaseID == pin.LeaseID || next.EnforcementSHA256 == pin.EnforcementSHA256 {
		t.Fatal("successor reused continuity lease", err)
	}
	cfg.Capsule.Host.AppArmorProfile = "another-profile"
	if _, err = cfg.ForGeneration(e); err == nil {
		t.Fatal("template accepted unreviewed profile")
	}
}

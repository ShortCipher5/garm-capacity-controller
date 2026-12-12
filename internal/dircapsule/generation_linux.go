//go:build linux

package dircapsule

import (
	"crypto/ed25519"
	"encoding/hex"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// ForGeneration applies the authenticated physical identity to a separately
// approved capsule configuration. Continuity still requires the live signed
// guardian response and cannot be reconstructed from this public pin.
func (c Config) ForGeneration(e dircustody.HostGenerationEvidence) (Config, error) {
	a := e.Result.Allocation
	if !e.Valid() || c.RunnerID != 0 || c.RunnerName != "" || a.StorageLayout != nativeidentity.DirCapsuleLayout || e.Platform.DaemonDevicePin.CgroupPath != "/sys/fs/cgroup/"+c.Host.DaemonSlice || e.Platform.DaemonAppArmorProfile != c.Host.AppArmorProfile {
		return Config{}, ErrAttachment
	}
	c.Allocation = a
	c.Paths = e.Result.Paths
	c.StoragePlatform = &e.Platform
	c.ExclusionPolicySHA = e.Result.ExclusionPolicySHA256
	c.LeaseID = nativeidentity.Fingerprint([]byte("garm-enrolled-capsule-lease/v1\x00" + a.Digest()))
	return c, nil
}

type GenerationContinuity struct {
	Capsule   Config `json:"capsule_enrollment"`
	PublicKey string `json:"guardian_public_key_hex"`
}

func (c GenerationContinuity) ForGeneration(e dircustody.HostGenerationEvidence) (dirintake.ContinuityPin, error) {
	cfg, err := c.Capsule.ForGeneration(e)
	key, decode := hex.DecodeString(c.PublicKey)
	if err != nil || decode != nil || len(key) != ed25519.PublicKeySize {
		return dirintake.ContinuityPin{}, ErrAttachment
	}
	pin := cfg.Pin(ed25519.PublicKey(key))
	if !pin.Valid() {
		return dirintake.ContinuityPin{}, ErrAttachment
	}
	return pin, nil
}

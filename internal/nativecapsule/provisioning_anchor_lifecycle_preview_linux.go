//go:build linux

package nativecapsule

import (
	"context"
	"path/filepath"

	"github.com/ShortCipher5/garm-capacity-controller/internal/capsulepeer"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeboundary"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedevice"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
)

// startWithAnchoredProvisioningPreview is only for the separately approved
// capsule experiment. No installed command calls it. It selects the anchored
// branch of the same birth step, not a second mkdir or a late reattachment.
func startWithAnchoredProvisioningPreview(ctx context.Context, c Configuration, limits nativeboundary.Observation, devices nativedevice.Boundary, budgets capsulepeer.PartitionSpec, artifacts nativezfs.HostArtifactRoot) (*Staged, error) {
	paths, err := artifacts.Paths(ctx)
	if err != nil || artifacts.ImageSHA256() != c.ImageSHA256 {
		return nil, ErrCapsule
	}
	c.Image = paths.Image
	c.Registry = paths.IDs
	c.StateParent = paths.State
	return startWithArtifactBirthMode(ctx, c, limits, devices, budgets, artifacts, true)
}

func createArtifactProvisioningBirthPreview(ctx context.Context, artifacts nativezfs.HostArtifactRoot, parent, birth string) (provisioningBirthAnchor, error) {
	if parent != filepath.Join(nativezfs.ArtifactMount, "state") {
		return provisioningBirthAnchor{}, ErrCapsule
	}
	root, state, err := artifacts.OpenHeldStateForProvisioningPreview(ctx)
	if err != nil {
		return provisioningBirthAnchor{}, ErrCapsule
	}
	defer root.Close()
	defer state.Close()
	return createProvisioningBirthAnchor(ctx, root, state, birth)
}

func (a provisioningBirthAnchor) currentDirectory(ctx context.Context) bool {
	s := a.state
	if s == nil || ctx == nil || ctx.Err() != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed {
		return false
	}
	if !s.birthAttached() || ctx.Err() != nil {
		s.closeLocked()
		return false
	}
	return true
}

// The standard constructor has no handle; its original behavior is untouched.
// An opted-in Staged cannot finish after losing its original birth attachment.
func (s *Staged) optionalProvisioningBirthCurrent(ctx context.Context) bool {
	return s.provisioningBirth.state == nil || s.provisioningBirth.currentDirectory(ctx)
}

//go:build linux

package dircustody

import (
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// FixedMedium is part of the original onboarding commitment. The root's
// unique mount ID is also observed independently in the setup record.
type FixedMedium struct {
	Role          string                `json:"role"`
	Backing       string                `json:"backing"`
	Device        uint64                `json:"device"`
	Inode         uint64                `json:"inode"`
	Loop          uint32                `json:"loop"`
	DiskSequence  uint64                `json:"disk_sequence"`
	LoopFlags     uint32                `json:"loop_flags"`
	Root          MountIdentitySnapshot `json:"root"`
	Options       string                `json:"options"`
	SuperOptions  string                `json:"super_options"`
	Manifest      string                `json:"manifest,omitempty"`
	ManifestSHA   string                `json:"manifest_sha256,omitempty"`
	ImageSHA      string                `json:"image_sha256,omitempty"`
	Admin         string                `json:"admin,omitempty"`
	IntentSHA     string                `json:"intent_sha256,omitempty"`
	IntentInode   uint64                `json:"intent_inode,omitempty"`
	DatabaseInode uint64                `json:"database_inode,omitempty"`
	BaseInodes    [3]uint64             `json:"base_inodes"`
}

func fixedPath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" && !strings.ContainsAny(p, " \t\r\n\\")
}

// Only the two dedicated pilot layouts are defined. An omitted baseline
// retains the legacy zero-infrastructure census.
func (c OnboardingConfig) CheckFixedMedia() error {
	if len(c.FixedMedia) == 0 {
		return nil
	}
	if c.HostMode != HostModeDedicated || len(c.FixedMedia) != 1 && len(c.FixedMedia) != 4 {
		return ErrHeld
	}
	for i, p := range c.PreservedBootMounts {
		if slices.Contains(c.PreservedBootMounts[:i], p) {
			return ErrHeld
		}
	}
	paths := []string{c.BackingDirectory, c.SourceRootDirectory, c.JournalDirectory, c.LoopReservationDir, c.AnchorStateDirectory, c.SetupStateFile}
	paths = append(paths, c.ExistingIncusPools...)
	for i, m := range c.FixedMedia {
		r := m.Root
		if !fixedPath(m.Backing) || !fixedPath(r.Path) || !r.Exists || r.MountID == 0 || r.Inode != 2 || r.DeviceMajor != 7 || r.DeviceMinor != m.Loop ||
			m.Device == 0 || m.Inode == 0 || m.DiskSequence == 0 || m.LoopFlags & ^uint32(unix.LO_FLAGS_READ_ONLY|unix.LO_FLAGS_AUTOCLEAR|unix.LO_FLAGS_DIRECT_IO) != 0 ||
			m.Options == "" || m.SuperOptions == "" || !slices.Contains(c.PreservedBootMounts, r.Path) {
			return ErrHeld
		}
		for _, p := range []string{m.Backing, r.Path} {
			for _, q := range paths {
				if q != "" && pathOverlaps(p, q) {
					return ErrHeld
				}
			}
			paths = append(paths, p)
		}
		for _, prior := range c.FixedMedia[:i] {
			if prior.Loop == m.Loop || prior.Root.MountID == r.MountID || prior.Device == m.Device && prior.Inode == m.Inode || m.IntentSHA != "" && prior.IntentSHA == m.IntentSHA {
				return ErrHeld
			}
		}
		if i == 0 {
			opts := strings.Split(m.Options, ",")
			if m.Role != "runtime" || r.Path != "/var/lib/garm-dir-egress-authority/runtime" || filepath.Base(m.Backing) != "runtime.raw" ||
				!fixedPath(m.Manifest) || !validHash(m.ManifestSHA) || !validHash(m.ImageSHA) ||
				m.Admin != "" || m.IntentSHA != "" || m.IntentInode != 0 || m.DatabaseInode != 0 || m.BaseInodes != [3]uint64{} ||
				!slices.Contains(opts, "ro") || slices.Contains(opts, "rw") || !slices.Contains(opts, "nosuid") || !slices.Contains(opts, "nodev") || !strings.HasPrefix(m.SuperOptions+",", "ro,") || m.LoopFlags&unix.LO_FLAGS_READ_ONLY == 0 {
				return ErrHeld
			}
			continue
		}
		role := []string{"", "sealed-c", "sealed-d", "sealed-e"}[i]
		if m.Role != role || filepath.Base(m.Backing) != "control.ext4" || !strings.HasSuffix("-"+filepath.Base(filepath.Dir(m.Backing)), "-"+role) ||
			!fixedPath(m.Admin) || !strings.HasPrefix(m.Admin, r.Path+"/") || !validHash(m.IntentSHA) || m.IntentInode == 0 || m.DatabaseInode == 0 ||
			m.Manifest != "" || m.ManifestSHA != "" || m.ImageSHA != "" {
			return ErrHeld
		}
		ids := map[uint64]bool{0: true, m.IntentInode: true, m.DatabaseInode: true}
		if len(ids) != 3 {
			return ErrHeld
		}
		for _, id := range m.BaseInodes {
			if ids[id] {
				return ErrHeld
			}
			ids[id] = true
		}
	}
	return nil
}

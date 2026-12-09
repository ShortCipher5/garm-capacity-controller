//go:build linux

package nativeimage

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const sourceManifestLimit = 8 << 20

type SourceCheck struct {
	ManifestSHA256           string `json:"manifest_sha256"`
	SourceInventoryMatched   bool   `json:"source_inventory_matched"`
	VendorProvenanceVerified bool   `json:"vendor_provenance_verified"`
	BootQualified            bool   `json:"boot_qualified"`
	ActivationAuthorized     bool   `json:"activation_authorized"`
}

// CheckSource checks an already staged candidate against an independently
// approved canonical manifest. It reads only. Its result is not a build receipt
// or a durable capability. Package provenance and dynamically discovered inputs
// outside the manifest's ELF contracts are not qualified.
func CheckSource(ctx context.Context, source, manifestPath, expected string) (SourceCheck, error) {
	return checkSourcePath(ctx, source, manifestPath, expected, false)
}

// CheckMountedRuntime verifies every mounted file and the ELF dependency
// inventory against the approved manifest. It accepts one read-only ext4
// root mount and rejects every overlay below it.
func CheckMountedRuntime(ctx context.Context, source, manifestPath, expected string) error {
	if !protectedExt4(source) {
		return ErrImage
	}
	_, err := checkSourcePath(ctx, source, manifestPath, expected, true)
	return err
}

// CheckMountedDirCapsuleRuntime checks the approved Incus 7 dir image and
// its actual mounted inventory without accepting legacy runtime manifests.
func CheckMountedDirCapsuleRuntime(ctx context.Context, source, manifestPath, expected string) (Manifest, error) {
	if !absolute(source) || safeDir(source) != nil || !protectedExt4(source) {
		return Manifest{}, ErrImage
	}
	m, err := readApprovedManifest(ctx, manifestPath, expected, Manifest.validateDirCapsule)
	if err != nil || inspectTree(source, m, true) != nil || ctx.Err() != nil {
		return Manifest{}, ErrImage
	}
	return m, nil
}

func protectedExt4(source string) bool {
	var fs unix.Statfs_t
	const flags = unix.ST_RDONLY | unix.ST_NOSUID | unix.ST_NODEV
	return unix.Statfs(source, &fs) == nil && fs.Type == unix.EXT4_SUPER_MAGIC && fs.Flags&flags == flags
}

func checkSourcePath(ctx context.Context, source, manifestPath, expected string, mountedImage bool) (SourceCheck, error) {
	if !absolute(source) || safeDir(source) != nil {
		return SourceCheck{}, ErrImage
	}
	m, err := ReadApprovedManifest(ctx, manifestPath, expected)
	if err != nil || inspectTree(source, m, mountedImage) != nil || ctx.Err() != nil {
		return SourceCheck{}, ErrImage
	}
	return SourceCheck{ManifestSHA256: expected, SourceInventoryMatched: true}, nil
}

// ReadApprovedManifest verifies the private input before any runtime mount or
// daemon is created. The caller must still verify the actual artifact bytes.
func ReadApprovedManifest(ctx context.Context, manifestPath, expected string) (Manifest, error) {
	return readApprovedManifest(ctx, manifestPath, expected, Manifest.Validate)
}

func readApprovedManifest(ctx context.Context, manifestPath, expected string, validate func(Manifest) error) (Manifest, error) {
	if ctx == nil || ctx.Err() != nil || !hash(expected) || !absolute(manifestPath) ||
		safeDir(filepath.Dir(manifestPath)) != nil {
		return Manifest{}, ErrImage
	}
	r, err := os.OpenRoot(filepath.Dir(manifestPath))
	if err != nil {
		return Manifest{}, ErrImage
	}
	defer r.Close()
	f, err := inspectionFile(r, filepath.Base(manifestPath), sourceManifestLimit, 0)
	if err != nil {
		return Manifest{}, ErrImage
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, sourceManifestLimit+1))
	if err != nil {
		return Manifest{}, ErrImage
	}
	return decodeApprovedManifest(raw, expected, validate)
}

func checkSource(ctx context.Context, raw []byte, expected string, inspectSource func(Manifest) error) (SourceCheck, error) {
	if ctx == nil || ctx.Err() != nil {
		return SourceCheck{}, ErrImage
	}
	m, err := decodeApprovedManifest(raw, expected, Manifest.Validate)
	if err != nil || inspectSource(m) != nil || ctx.Err() != nil {
		return SourceCheck{}, ErrImage
	}
	return SourceCheck{ManifestSHA256: expected, SourceInventoryMatched: true}, nil
}

func decodeApprovedManifest(raw []byte, expected string, validate func(Manifest) error) (Manifest, error) {
	var m Manifest
	if !hash(expected) || len(raw) > sourceManifestLimit || decodeInspection(raw, &m) != nil || validate(m) != nil || m.Digest() != expected {
		return Manifest{}, ErrImage
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(raw, canonical) {
		return Manifest{}, ErrImage
	}
	return m, nil
}

// HasRuntimeTool checks the fixed PATH used by the staged daemon and its
// helpers. Resolution stays inside the closed manifest inventory.
func (m Manifest) HasRuntimeTool(name string) bool {
	if name == "" || filepath.Base(name) != name {
		return false
	}
	for _, dir := range []string{"usr/sbin", "usr/bin", "sbin", "bin"} {
		resolved, err := m.resolve(dir + "/" + name)
		if err == nil && m.Files[resolved].Mode == 0555 {
			return true
		}
	}
	return false
}

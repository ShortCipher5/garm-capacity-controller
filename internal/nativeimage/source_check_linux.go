//go:build linux

package nativeimage

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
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
	if ctx == nil || ctx.Err() != nil || !hash(expected) || !absolute(source) || !absolute(manifestPath) ||
		safeDir(source) != nil || safeDir(filepath.Dir(manifestPath)) != nil {
		return SourceCheck{}, ErrImage
	}
	r, err := os.OpenRoot(filepath.Dir(manifestPath))
	if err != nil {
		return SourceCheck{}, ErrImage
	}
	defer r.Close()
	f, err := inspectionFile(r, filepath.Base(manifestPath), sourceManifestLimit, 0)
	if err != nil {
		return SourceCheck{}, ErrImage
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, sourceManifestLimit+1))
	if err != nil {
		return SourceCheck{}, ErrImage
	}
	return checkSource(ctx, raw, expected, func(m Manifest) error { return inspect(source, m) })
}

func checkSource(ctx context.Context, raw []byte, expected string, inspectSource func(Manifest) error) (SourceCheck, error) {
	if ctx == nil || ctx.Err() != nil || !hash(expected) || len(raw) > sourceManifestLimit {
		return SourceCheck{}, ErrImage
	}
	var m Manifest
	if decodeInspection(raw, &m) != nil || m.Validate() != nil || m.Digest() != expected {
		return SourceCheck{}, ErrImage
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(raw, canonical) {
		return SourceCheck{}, ErrImage
	}
	if ctx.Err() != nil || inspectSource(m) != nil || ctx.Err() != nil {
		return SourceCheck{}, ErrImage
	}
	return SourceCheck{ManifestSHA256: expected, SourceInventoryMatched: true}, nil
}

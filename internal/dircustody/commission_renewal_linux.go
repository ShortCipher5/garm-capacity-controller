//go:build linux

package dircustody

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const (
	originalSeal = "prospective-host.json"
	renewalSeal  = "prospective-renewal.json"
)

type HostCommissionRenewal = dircommission.HostCommissionRenewal

// A missing approval permits only the untouched original journal. With the
// platform floor installed, even restoring a snapshot of that journal holds.
func hostApproval(c InitialHostCommission) (string, error) {
	if !c.Scope.Valid() {
		return "", ErrHeld
	}
	raw, err := securefiles.ReadRootPublicRecord("/etc/garm-dir-renewal-" + c.Scope.PoolID)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	digest := strings.TrimSuffix(string(raw), "\n")
	if err != nil || !validHash(digest) {
		return "", ErrHeld
	}
	return digest, nil
}

func verifyCommissionRecord(dir *os.File, claim InitialHostCommission, original []byte) (bool, error) {
	approved, err := hostApproval(claim)
	if err != nil {
		return false, ErrHeld
	}
	return verifyApprovedCommission(dir, claim, original, approved)
}

// approved is the independent platform floor read by verifyCommissionRecord.
// The journal and claim cannot supply or replace that floor.
func verifyApprovedCommission(dir *os.File, claim InitialHostCommission, original []byte, approved string) (bool, error) {
	raw, err := readRecord(dir, renewalSeal)
	if approved == "" && errors.Is(err, errRecordAbsent) && bytes.Equal(original, canonical(claim)) {
		return false, nil
	}
	var r HostCommissionRenewal
	if approved == "" || err != nil || json.Unmarshal(raw, &r) != nil || !bytes.Equal(raw, canonical(r)) ||
		r.Digest() != approved && r.RebootDigest() != approved || !bytes.Equal(original, canonical(r.Previous)) || claim != r.Next {
		return false, ErrHeld
	}
	return true, nil
}

// RenewHostCommission validates the local, current host against the private
// plan. A read-only invocation reports whether this exact change is durable.
// Never initialize a missing first seal or replace an existing successor.
func RenewHostCommission(ctx context.Context, root, storage, handoff string, cfg OnboardingConfig, claim InitialHostCommission, r HostCommissionRenewal, apply bool) (bool, error) {
	return renewCommission(ctx, root, storage, handoff, cfg, claim, r, r.Digest(), apply)
}

func RebootHostCommission(ctx context.Context, root, storage, handoff string, cfg OnboardingConfig, claim InitialHostCommission, r HostCommissionRenewal, apply bool) (bool, error) {
	return renewCommission(ctx, root, storage, handoff, cfg, claim, r, r.RebootDigest(), apply)
}

func renewCommission(ctx context.Context, root, storage, handoff string, cfg OnboardingConfig, claim InitialHostCommission, r HostCommissionRenewal, digest string, apply bool) (bool, error) {
	if digest == "" || claim != r.Next || cfg.HostMode != HostModeDedicated || currentCommissionHost(ctx, root, cfg, claim, false) != nil {
		return false, ErrHeld
	}
	for _, path := range []string{root, storage, handoff} {
		if filepath.Clean(path) != path || path == "/" || managedgarm.ValidateSupervisorFilePath(filepath.Join(path, "inventory-record")) != nil {
			return false, ErrHeld
		}
	}
	dir, err := lockDirectory(root)
	if err != nil {
		return false, err
	}
	defer dir.Close()
	media, err := lockDirectory(storage)
	if err != nil {
		return false, err
	}
	defer media.Close()
	original, err := readRecord(dir, originalSeal)
	if err != nil || !bytes.Equal(original, canonical(r.Previous)) {
		return false, ErrHeld
	}
	entries, err := dir.Readdirnames(3)
	if err != nil || len(entries) < 1 || len(entries) > 2 {
		return false, ErrHeld
	}
	for _, name := range entries {
		if name != originalSeal && name != renewalSeal {
			return false, ErrHeld
		}
	}
	if names, err := media.Readdirnames(1); err != io.EOF || len(names) != 0 {
		return false, ErrHeld
	}
	hand, err := os.Open(handoff)
	if err != nil {
		return false, ErrHeld
	}
	defer hand.Close()
	if names, err := hand.Readdirnames(1); err != io.EOF || len(names) != 0 {
		return false, ErrHeld
	}
	approved, err := hostApproval(claim)
	if err != nil || approved != "" && approved != digest || ctx.Err() != nil {
		return false, ErrHeld
	}
	if len(entries) == 1 {
		if !apply {
			return false, nil
		}
		if approved != digest || writeRecord(dir, renewalSeal, canonical(r)) != nil {
			return false, ErrHeld
		}
	}
	renewed, err := verifyCommissionRecord(dir, claim, original)
	if err != nil || !renewed || approved != digest || dir.Sync() != nil {
		return false, ErrHeld
	}
	return true, nil
}

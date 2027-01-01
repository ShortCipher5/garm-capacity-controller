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
	"time"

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

// HostCommissionRenewalStatus classifies only the exact reviewed renewal on
// the actually commissioned host. FloorSHA256 and SuccessorSHA256 are empty
// for absent records; a present record has the exact domain-separated host
// review digest. A conflicting, malformed, or missing original is an error,
// never an "absent" classification. This is readback, not an authorization.
type HostCommissionRenewalStatus struct {
	Host               string `json:"host"`
	BootID             string `json:"boot_id"`
	PoolID             string `json:"pool_id"`
	HostIdentitySHA256 string `json:"host_identity_sha256"`
	ReviewSHA256       string `json:"review_sha256"`
	FloorSHA256        string `json:"floor_sha256"`
	SuccessorSHA256    string `json:"successor_sha256"`
	Installed          bool   `json:"installed"`
	ObservedUnix       int64  `json:"observed_unix"`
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

// ReadHostCommissionRenewalStatus verifies the live host and gives an
// independent reviewer a bounded read of the exact local floor and successor
// state while retaining the existing journal and storage locks. It is only
// for same-boot renewals and never creates, syncs, replaces or approves a record.
func ReadHostCommissionRenewalStatus(ctx context.Context, root, storage, handoff string, cfg OnboardingConfig, claim InitialHostCommission, r HostCommissionRenewal) (HostCommissionRenewalStatus, error) {
	return renewCommissionState(ctx, root, storage, handoff, cfg, claim, r, r.Digest(), false, true)
}

func renewCommission(ctx context.Context, root, storage, handoff string, cfg OnboardingConfig, claim InitialHostCommission, r HostCommissionRenewal, digest string, apply bool) (bool, error) {
	status, err := renewCommissionState(ctx, root, storage, handoff, cfg, claim, r, digest, apply, false)
	return status.Installed, err
}

func renewCommissionState(ctx context.Context, root, storage, handoff string, cfg OnboardingConfig, claim InitialHostCommission, r HostCommissionRenewal, digest string, apply, statusOnly bool) (HostCommissionRenewalStatus, error) {
	var zero HostCommissionRenewalStatus
	if ctx == nil || ctx.Err() != nil || (statusOnly && apply) || digest == "" || claim != r.Next || cfg.HostMode != HostModeDedicated || currentCommissionHost(ctx, root, cfg, claim, false) != nil {
		return zero, ErrHeld
	}
	for _, path := range []string{root, storage, handoff} {
		if filepath.Clean(path) != path || path == "/" || managedgarm.ValidateSupervisorFilePath(filepath.Join(path, "inventory-record")) != nil {
			return zero, ErrHeld
		}
	}
	dir, err := lockDirectory(root)
	if err != nil {
		return zero, err
	}
	defer dir.Close()
	media, err := lockDirectory(storage)
	if err != nil {
		return zero, err
	}
	defer media.Close()
	original, err := readRecord(dir, originalSeal)
	if err != nil || !bytes.Equal(original, canonical(r.Previous)) {
		return zero, ErrHeld
	}
	entries, err := dir.Readdirnames(3)
	if err != nil || len(entries) < 1 || len(entries) > 2 {
		return zero, ErrHeld
	}
	for _, name := range entries {
		if name != originalSeal && name != renewalSeal {
			return zero, ErrHeld
		}
	}
	if names, err := media.Readdirnames(1); err != io.EOF || len(names) != 0 {
		return zero, ErrHeld
	}
	hand, err := os.Open(handoff)
	if err != nil {
		return zero, ErrHeld
	}
	defer hand.Close()
	if names, err := hand.Readdirnames(1); err != io.EOF || len(names) != 0 {
		return zero, ErrHeld
	}
	if statusOnly {
		status, err := readLockedHostRenewalStatus(ctx, dir, claim, r, digest, original, entries, hostApproval)
		if err != nil {
			return zero, err
		}
		// Check that media and handoff are still empty before releasing the
		// original journal and storage locks. No status read authorizes a
		// subsequent write or replaces independent physical review.
		for _, f := range []*os.File{media, hand} {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return zero, ErrHeld
			}
			if names, err := f.Readdirnames(1); err != io.EOF || len(names) != 0 {
				return zero, ErrHeld
			}
		}
		if ctx.Err() != nil {
			return zero, ErrHeld
		}
		status.ObservedUnix = time.Now().UTC().Unix()
		if status.ObservedUnix <= 0 {
			return zero, ErrHeld
		}
		return status, nil
	}

	// Preserve the existing apply and legacy readback semantics.
	approved, err := hostApproval(claim)
	if err != nil || approved != "" && approved != digest || ctx.Err() != nil {
		return zero, ErrHeld
	}
	if len(entries) == 1 {
		if !apply {
			return makeHostRenewalStatus(claim, digest, approved, false), nil
		}
		if approved != digest || writeRecord(dir, renewalSeal, canonical(r)) != nil {
			return zero, ErrHeld
		}
	}
	renewed, err := verifyCommissionRecord(dir, claim, original)
	if err != nil || !renewed || approved != digest || dir.Sync() != nil {
		return zero, ErrHeld
	}
	return makeHostRenewalStatus(claim, digest, approved, true), nil
}

func makeHostRenewalStatus(claim InitialHostCommission, digest, approved string, installed bool) HostCommissionRenewalStatus {
	status := HostCommissionRenewalStatus{
		Host: claim.Scope.Host, BootID: claim.BootID, PoolID: claim.Scope.PoolID,
		HostIdentitySHA256: claim.Scope.HostIdentitySHA256, ReviewSHA256: digest,
		FloorSHA256: approved, Installed: installed,
	}
	if installed {
		status.SuccessorSHA256 = digest
	}
	return status
}

// readLockedHostRenewalStatus expects the existing caller-held journal and
// storage locks. Re-read the original bytes and directory entries; do not
// report an orphaned successor, changed floor, or unexpected journal state.
// The explicit floor reader parameter is used only by unit tests to exercise
// absent/matching/conflicting records without touching /etc.
func readLockedHostRenewalStatus(ctx context.Context, dir *os.File, claim InitialHostCommission, r HostCommissionRenewal, digest string, original []byte, entries []string, floor func(InitialHostCommission) (string, error)) (HostCommissionRenewalStatus, error) {
	var zero HostCommissionRenewalStatus
	if ctx == nil || ctx.Err() != nil || !validHash(digest) || r.Digest() != digest || claim != r.Next || !bytes.Equal(original, canonical(r.Previous)) {
		return zero, ErrHeld
	}
	approved, err := floor(claim)
	if err != nil || approved != "" && approved != digest {
		return zero, ErrHeld
	}
	raw, successorErr := readRecord(dir, renewalSeal)
	installed := successorErr == nil
	if installed {
		// Exact canonical reviewed bytes, not merely a valid generation.
		if len(entries) != 2 || approved != digest || !bytes.Equal(raw, canonical(r)) {
			return zero, ErrHeld
		}
	} else if len(entries) != 1 || !errors.Is(successorErr, errRecordAbsent) {
		return zero, ErrHeld
	}
	again, err := readRecord(dir, originalSeal)
	if err != nil || !bytes.Equal(again, original) {
		return zero, ErrHeld
	}
	// Detect mismatched listing or an extra file, including a partial write.
	if _, err = dir.Seek(0, io.SeekStart); err != nil {
		return zero, ErrHeld
	}
	names, err := dir.Readdirnames(3)
	if err != nil || len(names) != len(entries) {
		return zero, ErrHeld
	}
	for _, name := range names {
		if name != originalSeal && (name != renewalSeal || !installed) {
			return zero, ErrHeld
		}
	}
	successorAgain, successorErr := readRecord(dir, renewalSeal)
	if installed && (successorErr != nil || !bytes.Equal(successorAgain, raw)) ||
		!installed && !errors.Is(successorErr, errRecordAbsent) {
		return zero, ErrHeld
	}
	rechecked, err := floor(claim)
	if err != nil || rechecked != approved || ctx.Err() != nil {
		return zero, ErrHeld
	}
	status := makeHostRenewalStatus(claim, digest, approved, installed)
	status.ObservedUnix = time.Now().UTC().Unix()
	if status.ObservedUnix <= 0 || ctx.Err() != nil {
		return zero, ErrHeld
	}
	return status, nil
}

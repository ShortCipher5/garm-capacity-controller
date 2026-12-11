//go:build linux

package nativecapsule

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type hostIdentity struct {
	MachineSHA256 string
	BootID        string
}

// VerifyHostPin binds the root-controlled installation to the independently
// enrolled machine before startup performs any host changes.
func VerifyHostPin(expected string) error {
	_, err := observeHost(expected)
	return err
}

// CommissioningBootID observes the commissioned protected host and its current
// kernel boot independently of any native daemon or runner.
func CommissioningBootID(expected string) (string, error) {
	id, err := observeHost(expected)
	return id.BootID, err
}

func observeHost(expected string) (hostIdentity, error) {
	if os.Geteuid() != 0 || !hash(expected) || secure("/etc/machine-id", false) != nil {
		return hostIdentity{}, ErrCapsule
	}
	machine, err := confinementRead("/etc/machine-id", 64)
	if err != nil {
		return hostIdentity{}, ErrCapsule
	}
	boot, err := confinementRead("/proc/sys/kernel/random/boot_id", 64)
	if err != nil {
		return hostIdentity{}, ErrCapsule
	}
	return matchHostIdentity(string(machine), string(boot), expected)
}

func matchHostIdentity(machine, boot, expected string) (hostIdentity, error) {
	machine, boot = strings.TrimSuffix(machine, "\n"), strings.TrimSuffix(boot, "\n")
	split := strings.Split(boot, "-")
	if len(split) != 5 || len(split[0]) != 8 || len(split[1]) != 4 || len(split[2]) != 4 ||
		len(split[3]) != 4 || len(split[4]) != 12 || !nonZeroID(strings.Join(split, "")) || !nonZeroID(machine) {
		return hostIdentity{}, ErrCapsule
	}
	pin := sha256.Sum256([]byte(machine))
	if hex.EncodeToString(pin[:]) != expected {
		return hostIdentity{}, ErrCapsule
	}
	return hostIdentity{expected, boot}, nil
}

func nonZeroID(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == 16 && hex.EncodeToString(raw) == value && value != strings.Repeat("0", 32)
}

type startupRecord struct {
	Version                                                                     int
	HostIdentity                                                                hostIdentity
	Host, Birth, PolicyDigest, NativeKey                                        string
	NativeSHA256, ImageSHA256, ManifestSHA256, EgressDigest, RunnerImagesDigest string
	ArtifactDatasetGUID, ZPoolGUID, ZPoolLoadGUID                               string
	Dataset, DatasetGUID, RuntimeGUID, PoolDatasetGUID                          string
	DelegatedUserNamespace, ParentCgroup, GuestCgroup                           uint64
	ParentDeviceLink, GuestDeviceLink                                           uint32
	Admin                                                                       adminSurface
}

type startupOwnerRecord struct {
	StartupDigest, Generation, Scope string
}

// SealStartup records the kernel-backed capsule proof only after exact
// resource bootstrap and storage sealing. No disk record is read back to
// manufacture this authority on restart.
func (r *Running) SealStartup(ctx context.Context, host, policyDigest, nativeKey string) error {
	if host == "" || !hash(policyDigest) || !hash(nativeKey) || r.CheckScope(ctx) != nil {
		return ErrCapsule
	}
	r.budgets.mu.Lock()
	sealed := r.budgets.sealed != nil
	r.budgets.mu.Unlock()
	machine, err := observeHost(r.staged.host.MachineSHA256)
	if !sealed || err != nil || machine != r.staged.host || !hash(r.staged.image.manifestSHA256) || ctx.Err() != nil {
		return ErrCapsule
	}
	artifacts, err := r.staged.artifacts.Observe(ctx)
	if err != nil || !artifacts.Fresh() {
		return ErrCapsule
	}
	g := r.confinement
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failed || g.surface == (adminSurface{}) || g.startupDigest != "" || !hash(g.imagesDigest) || g.updatesImage != "" {
		return ErrCapsule
	}
	disk, parent, guests := r.storage.Record(), r.staged.devices.Record(), r.staged.guestDevices.Record()
	record := startupRecord{
		Version: 1, HostIdentity: machine, Host: host, Birth: r.BirthID(), PolicyDigest: policyDigest,
		NativeKey: nativeKey, NativeSHA256: r.nativeSHA, ImageSHA256: r.staged.imageSHA, EgressDigest: r.EgressDigest(),
		ManifestSHA256: r.staged.image.manifestSHA256, RunnerImagesDigest: g.imagesDigest,
		ArtifactDatasetGUID: artifacts.RootGUID(), ZPoolGUID: artifacts.PoolGUID(), ZPoolLoadGUID: artifacts.PoolLoadGUID(),
		Dataset: disk.Dataset, DatasetGUID: disk.GUID, RuntimeGUID: disk.RuntimeGUID, PoolDatasetGUID: disk.PoolGUID,
		DelegatedUserNamespace: disk.UserNamespace, ParentCgroup: parent.CgroupID, GuestCgroup: guests.CgroupID,
		ParentDeviceLink: parent.LinkID, GuestDeviceLink: guests.LinkID, Admin: g.surface,
	}
	raw, err := json.Marshal(record)
	if err != nil || ctx.Err() != nil || writeStartupRecord(r.staged.directory, "confinement-startup.json", raw) != nil {
		g.failed = true
		return ErrCapsule
	}
	sum := sha256.Sum256(raw)
	g.startupDigest = hex.EncodeToString(sum[:])
	return nil
}

// PrepareImageUpload durably consumes exactly one startup upload. The request
// gate clears that authority on first use before any byte can reach Incus.
func (r *Running) PrepareImageUpload(ctx context.Context, fingerprint string) error {
	if !hash(fingerprint) || r.CheckScope(ctx) != nil {
		return ErrCapsule
	}
	g := r.confinement
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failed || g.updatesImage != "" || g.startupDigest != "" || g.imagesDigest != "" ||
		writeStartupRecord(r.staged.directory, "runner-image-"+fingerprint+"-attempt", []byte(fingerprint)) != nil {
		return ErrCapsule
	}
	g.updatesImage = fingerprint
	return nil
}

func (r *Running) authorizesImageUpload(fingerprint string) bool {
	g := r.confinement
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failed || g.startupDigest != "" || g.updatesImage != fingerprint {
		return false
	}
	g.updatesImage = ""
	return true
}

func (r *Running) RecordRunnerImages(ctx context.Context, fingerprints []string) error {
	if len(fingerprints) == 0 || !slices.IsSorted(fingerprints) || r.CheckScope(ctx) != nil {
		return ErrCapsule
	}
	g := r.confinement
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failed || g.updatesImage != "" || g.startupDigest != "" || g.imagesDigest != "" {
		return ErrCapsule
	}
	for i, fp := range fingerprints {
		if !hash(fp) || (i > 0 && fp == fingerprints[i-1]) {
			return ErrCapsule
		}
		raw, err := confinementRead(filepath.Join(r.staged.directory, "runner-image-"+fp+"-attempt"), 64)
		if err != nil || string(raw) != fp {
			return ErrCapsule
		}
	}
	raw, err := json.Marshal(fingerprints)
	if err != nil || ctx.Err() != nil || writeStartupRecord(r.staged.directory, "runner-images-complete.json", raw) != nil {
		return ErrCapsule
	}
	digest := sha256.Sum256(raw)
	g.imagesDigest = hex.EncodeToString(digest[:])
	return nil
}

func (r *Running) CheckStartup(ctx context.Context) error {
	if r.CheckScope(ctx) != nil {
		return ErrCapsule
	}
	host, err := observeHost(r.staged.host.MachineSHA256)
	g := r.confinement
	g.mu.Lock()
	defer g.mu.Unlock()
	if err != nil || host != r.staged.host {
		g.failed = true
	}
	if g.failed || !hash(g.startupDigest) || ctx.Err() != nil {
		return ErrCapsule
	}
	return nil
}

// BindOwner joins the fresh owner generation to the exact sealed startup.
// The mTLS writer and independent retirement custodian still have to enroll
// that generation before the owner can spend a write attempt.
func (r *Running) BindOwner(ctx context.Context, generation, scope string) error {
	if !hash(generation) || !hash(scope) || r.CheckStartup(ctx) != nil {
		return ErrCapsule
	}
	g := r.confinement
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.failed || g.owner != (startupOwnerRecord{}) || ctx.Err() != nil {
		return ErrCapsule
	}
	record := startupOwnerRecord{g.startupDigest, generation, scope}
	raw, err := json.Marshal(record)
	if err != nil || writeStartupRecord(r.staged.directory, "confinement-owner.json", raw) != nil {
		g.failed = true
		return ErrCapsule
	}
	g.owner = record
	return nil
}

func (r *Running) MatchesOwner(generation, scope string) bool {
	if r == nil || r.confinement == nil {
		return false
	}
	g := r.confinement
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.failed && hash(g.startupDigest) && hash(generation) && hash(scope) &&
		g.owner == (startupOwnerRecord{g.startupDigest, generation, scope})
}

func writeStartupRecord(directory, name string, raw []byte) error {
	f, err := os.OpenFile(filepath.Join(directory, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrCapsule
	}
	n, err := f.Write(raw)
	se, ce := f.Sync(), f.Close()
	if err != nil || n != len(raw) || se != nil || ce != nil || syncDir(directory) != nil {
		return ErrCapsule
	}
	return nil
}

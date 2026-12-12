//go:build linux

package dircustody

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedevice"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"golang.org/x/sys/unix"
)

// HostGenerationSpec is protected platform configuration plus the exact
// writer-authorized request. Key material remains on the local platform.
type HostGenerationSpec struct {
	Onboarding               OnboardingConfig
	HandoffDirectory         string
	Platform                 PlatformConfig
	DeviceRegistry           string
	DevicePinRoot            string
	StateDirectory           string
	Storage                  AllocateSpec
	Policy                   nativeapi.PolicySpec
	Epoch                    uint64
	PreviousSHA256           string
	BaseCertificate, BaseKey []byte
}

type nativeBirthIntent struct {
	Request, Scope, Previous, Domain, OwnerEpoch, OwnerScope string
	Epoch                                                    uint64
	Certificate, Key                                         []byte
}

func birthStateDirectory(parent *os.File, name string) (*os.File, error) {
	fd := int(parent.Fd())
	if err := unix.Mkdirat(fd, name, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	if err := parent.Sync(); err != nil {
		return nil, err
	}
	child, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(child), name)
	var st unix.Stat_t
	if unix.Fstat(child, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, ErrHeld
	}
	return f, nil
}

func randomBirthDigest() (string, error) {
	var raw [32]byte
	_, err := rand.Read(raw[:])
	return hex.EncodeToString(raw[:]), err
}

func nativeBirthKey(name string) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	cert := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), nil
}

func nativeBirthSpec(dir *os.File, in HostGenerationSpec) (AllocateSpec, nativeBirthIntent, error) {
	spec := in.Storage
	zero := nativeBirthIntent{}
	policy, err := nativeapi.NewGuardedDirPolicy(in.Policy)
	if err != nil || policy.Host() != spec.Host || policy.Controller() != spec.Controller || in.Epoch == 0 ||
		(in.Epoch > 1) != validHash(in.PreviousSHA256) || (in.Epoch == 1 && in.PreviousSHA256 != "") {
		return spec, zero, ErrHeld
	}
	scope := commitment("garm-host-native-generation/v1", struct {
		Storage  AllocateSpec
		Policy   nativeapi.PolicySpec
		Platform PlatformConfig
		Registry string
		PinRoot  string
	}{spec, in.Policy, in.Platform, in.DeviceRegistry, in.DevicePinRoot})
	m := nativeBirthIntent{Request: spec.AllocationID, Scope: scope, Epoch: in.Epoch, Previous: in.PreviousSHA256}
	raw, err := readRecord(dir, "native-birth.json")
	switch {
	case err == nil:
		if json.Unmarshal(raw, &m) != nil || !bytes.Equal(canonical(m), raw) || m.Request != spec.AllocationID || m.Scope != scope ||
			m.Epoch != in.Epoch || m.Previous != in.PreviousSHA256 {
			return spec, zero, ErrHeld
		}
	case errors.Is(err, errRecordAbsent):
		if in.Epoch == 1 {
			m.Domain, m.OwnerEpoch, m.OwnerScope = spec.DomainID, spec.OwnerIncarnation, spec.OwnerScopeSHA256
			m.Certificate, m.Key = in.BaseCertificate, bytes.Clone(in.BaseKey)
		} else {
			if m.Domain, err = randomBirthDigest(); err != nil {
				return spec, zero, err
			}
			if m.OwnerEpoch, err = randomBirthDigest(); err != nil {
				return spec, zero, err
			}
			if m.OwnerScope, err = randomBirthDigest(); err != nil {
				return spec, zero, err
			}
			if m.Certificate, m.Key, err = nativeBirthKey(spec.Host); err != nil {
				return spec, zero, err
			}
		}
	default:
		return spec, zero, err
	}
	pair, err := tls.X509KeyPair(m.Certificate, m.Key)
	if err != nil || len(pair.Certificate) != 1 {
		return spec, zero, ErrHeld
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return spec, zero, ErrHeld
	}
	key := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	policy, err = policy.GuardedDirGeneration(m.Domain)
	if err != nil {
		return spec, zero, ErrHeld
	}
	if in.Epoch == 1 && (spec.NativeServerKey != hex.EncodeToString(key[:]) || policy.Digest() != spec.PolicyDigest) {
		return spec, zero, ErrHeld
	}
	spec.DomainID, spec.OwnerIncarnation, spec.OwnerScopeSHA256 = m.Domain, m.OwnerEpoch, m.OwnerScope
	spec.NativeServerKey = hex.EncodeToString(key[:])
	spec.NativeOrigin = nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + m.Domain))
	spec.NativeScope = nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + m.Domain + "\x00" + spec.NativeProject))
	spec.PolicyDigest = policy.Digest()
	if ValidateAllocateSpec(spec) != nil {
		return spec, zero, ErrHeld
	}
	if raw == nil {
		if err := writeRecord(dir, "native-birth.json", canonical(m)); err != nil {
			return spec, zero, err
		}
	}
	return spec, m, nil
}

// Fresh device links are installed only on the reviewed empty cgroup. A
// completed link is reusable solely when its registry record and effective
// kernel attachment still agree. An interrupted kernel attach stays held.
func generationPlatform(ctx context.Context, in HostGenerationSpec, r AllocationResult) (PlatformConfig, string, error) {
	cfg := in.Platform
	id := r.Allocation.DomainID
	path := filepath.Join(in.DeviceRegistry, id, "dir-devices-complete.json")
	if managedgarm.ValidateSupervisorFilePath(filepath.Join(in.DeviceRegistry, "guard")) != nil || !filepath.IsAbs(in.DevicePinRoot) || cfg.RequireLiveDaemonInGrp || !validHash(id) {
		return cfg, "", ErrHeld
	}
	var pin nativedevice.DirDaemonPinSpec
	if _, err := os.Lstat(filepath.Join(in.DeviceRegistry, id)); errors.Is(err, os.ErrNotExist) {
		pin, err = nativedevice.InstallDirDaemonFilter(ctx, id, cfg.DaemonDevicePin.CgroupPath, in.DeviceRegistry, in.DevicePinRoot)
		if err != nil {
			return cfg, "", err
		}
	} else {
		if err != nil || managedgarm.ValidateSupervisorFilePath(path) != nil {
			return cfg, "", ErrHeld
		}
		raw, err := securefiles.Read(path, 16384)
		if err != nil || json.Unmarshal(raw, &pin) != nil || !bytes.Equal(canonical(pin), raw) {
			return cfg, "", ErrHeld
		}
	}
	if pin.BirthID != id || pin.CgroupPath != cfg.DaemonDevicePin.CgroupPath || pin.PinPath != filepath.Join(in.DevicePinRoot, "dir-daemon-devices-"+id) || nativedevice.VerifyDirDaemonFilter(ctx, pin) != nil {
		return cfg, "", ErrHeld
	}
	cfg.DaemonDevicePin = pin
	digest, err := ComputePlatformPolicySHA256(cfg, r.Allocation, r.Paths)
	if err != nil {
		return cfg, "", err
	}
	report := PreflightPlatform(ctx, cfg, Enrollment{Allocation: r.Allocation, Paths: r.Paths, PolicySHA256: digest})
	if !report.Ready || report.PolicySHA256 != digest {
		return cfg, "", ErrPlatformBoundary
	}
	return cfg, digest, nil
}

// HostGenerationEvidence contains public identity and measured platform state
// for independent services. It conveys no signing or promotion authority.
type HostGenerationEvidence struct {
	Result   AllocationResult `json:"result"`
	Platform PlatformConfig   `json:"platform"`
	Epoch    uint64           `json:"epoch"`
	Previous string           `json:"previous,omitempty"`
}

func (e HostGenerationEvidence) Valid() bool {
	a := e.Result.Allocation
	digest, err := ComputePlatformPolicySHA256(e.Platform, a, e.Result.Paths)
	return err == nil && a.Staged() && a.RequestKey == a.ID && e.Platform.DaemonDevicePin.BirthID == a.DomainID && e.Epoch > 0 &&
		(e.Epoch == 1 && e.Previous == "" || e.Epoch > 1 && validHash(e.Previous)) && digest == e.Result.ExclusionPolicySHA256
}

// ReadHostGeneration opens the separately mounted root-owned handoff, never
// the native-key journal. Callers must also authenticate the current fence
// before using a generation for dispatch.
func ReadHostGeneration(path string, epoch uint64) (HostGenerationEvidence, error) {
	var e HostGenerationEvidence
	if epoch == 0 {
		return e, ErrHeld
	}
	file := filepath.Join(path, "enrollment-"+strconv.FormatUint(epoch, 10)+".json")
	if managedgarm.ValidateSupervisorFilePath(file) != nil {
		return e, ErrHeld
	}
	raw, err := securefiles.ReadRootPublicGeneration(file)
	if err != nil || json.Unmarshal(raw, &e) != nil || !bytes.Equal(raw, canonical(e)) || e.Epoch != epoch || !e.Valid() {
		return HostGenerationEvidence{}, ErrHeld
	}
	return e, nil
}

// PrepareHostGeneration stages a pinned Incus certificate and key directly
// into the freshly verified private ext4 source before capsule daemon birth.
// An ambiguous allocation resumes its immutable intent. It never overwrites
// native state or exposes the native private key in its public result.
func PrepareHostGeneration(ctx context.Context, in HostGenerationSpec) (AllocationResult, error) {
	return prepareHostGeneration(ctx, in, "", "")
}

// PrepareHostGenerationFromBacking is the approved-job entry point. It
// consumes only the original prepared image, with normal native generation,
// predecessor and independent commissioning checks after the handoff.
func PrepareHostGenerationFromBacking(ctx context.Context, in HostGenerationSpec, preparationID, backingDigest string) (AllocationResult, error) {
	if !validHash(preparationID) || !validHash(backingDigest) {
		return AllocationResult{}, ErrHeld
	}
	return prepareHostGeneration(ctx, in, preparationID, backingDigest)
}

func validGenerationInput(ctx context.Context, in HostGenerationSpec) bool {
	return !(ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || ValidateAllocateSpec(in.Storage) != nil || !in.Onboarding.CoversBacking(in.Storage) ||
		in.Storage.StorageLayout != nativeidentity.DirCapsuleLayout || filepath.Clean(in.StateDirectory) != in.StateDirectory ||
		in.StateDirectory == in.Storage.ReservationDir || in.StateDirectory == in.HandoffDirectory || in.HandoffDirectory == in.Storage.ReservationDir)
}

func prepareHostGeneration(ctx context.Context, in HostGenerationSpec, id, digest string) (AllocationResult, error) {
	var zero AllocationResult
	if !validGenerationInput(ctx, in) {
		return zero, ErrHeld
	}
	parent, err := lockDirectory(in.StateDirectory)
	if err != nil {
		return zero, err
	}
	defer parent.Close()
	var prepared *idleReady
	if id != "" {
		_, prepared, err = idleLocked(ctx, parent, in, id, digest, idleTransfer, productionIdleEffects())
		if err != nil || prepared == nil {
			return zero, ErrHeld
		}
	} else if !idleAbsent(parent, idleActive(in.Storage.AllocationID)) {
		return zero, ErrHeld
	}
	dir, err := birthStateDirectory(parent, in.Storage.AllocationID)
	if err != nil {
		return zero, err
	}
	defer dir.Close()
	if in.Epoch > 1 {
		if err := archivePredecessor(ctx, in); err != nil {
			return zero, err
		}
	}
	spec, material, err := nativeBirthSpec(dir, in)
	if err != nil {
		return zero, err
	}
	defer clear(material.Key)
	result, err := allocateLaneStorageWithBacking(ctx, spec, in.Onboarding.MinFreeBytes, productionAllocEffects(), prepared)
	if err != nil {
		return zero, err
	}
	if !remotedisktelemetry.VerifyGuardedDirSource(ctx, result.Allocation, result.Paths) {
		return zero, ErrHeld
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, result.Paths.SourceDirectory, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return zero, err
	}
	mount := os.NewFile(uintptr(fd), "native-storage")
	defer mount.Close()
	identity, err := statxDirMount(fd, unix.S_IFDIR)
	if err != nil || identity != result.Allocation.SourceDirectory {
		return zero, ErrHeld
	}
	native, err := birthStateDirectory(mount, "incus")
	if err != nil {
		return zero, err
	}
	defer native.Close()
	expected := canonical(result.Allocation.Digest())
	raw, err := readRecord(dir, "native-staged.json")
	committed := err == nil && bytes.Equal(raw, expected)
	if !committed {
		if !errors.Is(err, errRecordAbsent) {
			return zero, ErrHeld
		}
		files, err := native.Readdirnames(-1)
		if err != nil {
			return zero, err
		}
		for _, name := range files {
			if name != "server.crt" && name != "server.key" {
				return zero, ErrHeld
			}
		}
	}
	for _, file := range []struct {
		name string
		data []byte
	}{{"server.key", material.Key}, {"server.crt", material.Certificate}} {
		got, err := readRecord(native, file.name)
		if err == nil && bytes.Equal(got, file.data) {
			continue
		}
		if committed || !errors.Is(err, errRecordAbsent) {
			return zero, ErrHeld
		}
		if err := writeRecord(native, file.name, file.data); err != nil {
			return zero, err
		}
	}
	if !remotedisktelemetry.VerifyGuardedDirSource(ctx, result.Allocation, result.Paths) {
		return zero, ErrHeld
	}
	if !committed {
		if err := writeRecord(dir, "native-staged.json", expected); err != nil {
			return zero, err
		}
	}
	cfg, digest, err := generationPlatform(ctx, in, result)
	if err != nil {
		return zero, err
	}
	result.ExclusionPolicySHA256 = digest
	// Independent host-local services can import this immutable public
	// enrollment material. The private native key is never included.
	e := HostGenerationEvidence{result, cfg, in.Epoch, in.PreviousSHA256}
	if !e.Valid() {
		return zero, ErrHeld
	}
	evidence := canonical(e)
	name := strconv.FormatUint(in.Epoch, 10)
	if err := securefiles.PublishRootPublicGeneration(filepath.Join(in.HandoffDirectory, "enrollment-"+name+".json"), evidence); err != nil {
		return zero, err
	}
	if err := securefiles.PublishRootPublicGeneration(filepath.Join(in.HandoffDirectory, name+".json"), canonical(result.Allocation)); err != nil {
		return zero, err
	}
	return result, nil
}

//go:build linux

// capacity-dir-lane-birth runs within the commissioned local host root and
// kernel boundary. Only the socket-activated unprivileged lane uid can ask
// for a writer reservation by its opaque id.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirfence"
	"github.com/ShortCipher5/garm-capacity-controller/internal/lanebirth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type writerConfig struct {
	ExpectedLineageID string               `json:"expected_lineage_id,omitempty"`
	PublicKey         string               `json:"public_key"`
	Endpoint          string               `json:"endpoint"`
	Pin               string               `json:"server_leaf_fingerprint"`
	TLS               securefiles.TLSFiles `json:"tls"`
}
type fenceConfig struct {
	Endpoint string               `json:"endpoint"`
	Pin      string               `json:"server_spki_sha256"`
	TLS      securefiles.TLSFiles `json:"tls"`
}
type config struct {
	PreparationSeedFile string                    `json:"preparation_seed_file,omitempty"`
	Commissioning       *commissioningConfig      `json:"initial_commissioning,omitempty"`
	HandoffDirectory    string                    `json:"handoff_directory"`
	PoolScoped          bool                      `json:"pool_scoped,omitempty"`
	Platform            dircustody.PlatformConfig `json:"storage_platform"`
	DeviceRegistry      string                    `json:"device_registry"`
	DevicePinRoot       string                    `json:"device_pin_root"`
	Enabled             bool                      `json:"enable_host_generation"`
	StateDirectory      string                    `json:"state_directory"`
	PeerUID             uint32                    `json:"peer_uid"`
	RepositoryNumericID int64                     `json:"repository_numeric_id"`
	BaseCertificate     string                    `json:"base_certificate_file"`
	BaseKey             string                    `json:"base_key_file"`
	OnboardingFile      string                    `json:"onboarding_config"`
	OnboardingDigest    string                    `json:"onboarding_sha256"`
	Policy              nativeapi.PolicySpec      `json:"native_policy"`
	Storage             dircustody.AllocateSpec   `json:"storage"`
	Writer              writerConfig              `json:"writer"`
	Fence               fenceConfig               `json:"fence"`
}

func load(path string, target any) error {
	raw, err := securefiles.Read(path, 1<<20)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(target) != nil || dec.Decode(new(any)) != io.EOF {
		return lanebirth.ErrHeld
	}
	return nil
}

func run(ctx context.Context, mode, path string) error {
	return runBirth(ctx, mode, path, "")
}

func runBirth(ctx context.Context, mode, path, reviewPath string) error {
	if mode == "inventory-discover" {
		return discoverInventory(ctx, path)
	}
	if mode == "inventory" || mode == "inventory-check" || mode == "inventory-check-unborn" || mode == "inventory-recovery" {
		if (mode == "inventory-recovery") != (reviewPath != "") {
			return lanebirth.ErrHeld
		}
		return runInventory(ctx, mode, path, reviewPath)
	}
	reboot := mode == "reboot-commission" || mode == "reboot-commission-apply"
	renew := reboot || mode == "renew-commission" || mode == "renew-commission-apply" || mode == "renew-commission-status"
	if renew != (reviewPath != "") || !renew && mode != "check" && mode != "serve" && mode != "commission" {
		return errors.New("usage: capacity-dir-lane-birth check|serve|commission|inventory-discover|inventory-check|inventory-check-unborn|inventory CONFIG")
	}
	live := mode != "check"
	if live && (os.Geteuid() != 0 || managedgarm.ValidateSupervisorFilePath(path) != nil) {
		return lanebirth.ErrHeld
	}
	var c config
	if err := load(path, &c); err != nil {
		return err
	}
	terminalKey, err := hex.DecodeString(c.Writer.PublicKey)
	if err != nil || len(terminalKey) != ed25519.PublicKeySize || hex.EncodeToString(terminalKey) != c.Writer.PublicKey {
		return lanebirth.ErrHeld
	}
	if c.Platform.LoopReservationDir == c.Storage.LoopReservationDir || !filepath.IsAbs(c.HandoffDirectory) || c.HandoffDirectory == c.StateDirectory || c.HandoffDirectory == c.Storage.ReservationDir || c.Platform.Boundary != dircustody.PlatformBoundaryName || c.Platform.DaemonDevicePin.CgroupPath == "" || !filepath.IsAbs(c.DeviceRegistry) || !filepath.IsAbs(c.DevicePinRoot) || c.RepositoryNumericID <= 0 || c.PeerUID == 0 || !filepath.IsAbs(c.StateDirectory) || c.StateDirectory != filepath.Clean(c.StateDirectory) || c.StateDirectory == c.Storage.ReservationDir || dircustody.ValidateAllocateSpec(c.Storage) != nil || live && !renew && !c.Enabled {
		return lanebirth.ErrHeld
	}
	for _, p := range []string{c.BaseKey, c.BaseCertificate, c.OnboardingFile, c.Writer.TLS.Key, c.Writer.TLS.Certificate, c.Writer.TLS.CA, c.Fence.TLS.Key, c.Fence.TLS.Certificate, c.Fence.TLS.CA} {
		if live && managedgarm.ValidateSupervisorFilePath(p) != nil {
			return lanebirth.ErrHeld
		}
	}
	var onboard dircustody.OnboardingConfig
	if err := load(c.OnboardingFile, &onboard); err != nil {
		return err
	}
	if onboard.CheckFixedMedia() != nil || c.OnboardingDigest != onboard.Digest() || !onboard.CoversBacking(c.Storage) {
		return errors.New("host onboarding digest or scope unavailable")
	}
	pol, err := nativeapi.NewGuardedDirPolicy(c.Policy)
	if err != nil || pol.Digest() != c.Storage.PolicyDigest || pol.Host() != c.Storage.Host || pol.Controller() != c.Storage.Controller {
		return errors.New("host native policy unavailable")
	}
	cert, err := securefiles.Read(c.BaseCertificate, 1<<18)
	if err != nil {
		return err
	}
	key, err := securefiles.Read(c.BaseKey, 1<<18)
	if err != nil {
		return err
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil || len(pair.Certificate) != 1 {
		return lanebirth.ErrHeld
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if hex.EncodeToString(pin[:]) != c.Storage.NativeServerKey {
		return errors.New("host native certificate pin differs")
	}
	var commission *commissioner
	if c.Commissioning != nil {
		commission, err = makeCommissioner(c, onboard, pair, live)
		if err != nil {
			return err
		}
	}
	if mode == "commission" {
		if commission == nil {
			return lanebirth.ErrHeld
		}
		return commission.serve(ctx)
	}
	wt, err := securefiles.LoadTLS(c.Writer.TLS)
	if err != nil {
		return err
	}
	ft, err := securefiles.LoadTLS(c.Fence.TLS)
	if err != nil {
		return err
	}
	writerLeaf, err := x509.ParseCertificate(wt.Certificates[0].Certificate[0])
	if err != nil {
		return err
	}
	if c.Commissioning != nil && nativeidentity.Fingerprint(writerLeaf.Raw) != c.Commissioning.BirthClientLeaf {
		return lanebirth.ErrHeld
	}
	fenceLeaf, err := x509.ParseCertificate(ft.Certificates[0].Certificate[0])
	if err != nil {
		return err
	}
	if bytes.Equal(writerLeaf.RawSubjectPublicKeyInfo, fenceLeaf.RawSubjectPublicKeyInfo) || bytes.Equal(leaf.RawSubjectPublicKeyInfo, fenceLeaf.RawSubjectPublicKeyInfo) || bytes.Equal(leaf.RawSubjectPublicKeyInfo, writerLeaf.RawSubjectPublicKeyInfo) {
		return errors.New("host roles require independent key pairs")
	}
	if c.Writer.ExpectedLineageID != "" && !validLineage(c.Writer.ExpectedLineageID) {
		return lanebirth.ErrHeld
	}
	var prepKey ed25519.PrivateKey
	if c.PreparationSeedFile != "" {
		if commission == nil {
			return lanebirth.ErrHeld
		}
		commissionLeaf, err := x509.ParseCertificate(commission.server.TLSConfig.Certificates[0].Certificate[0])
		if err != nil {
			return lanebirth.ErrHeld
		}
		prepKey, err = loadPreparationKey(c, live, terminalKey, leaf, writerLeaf, fenceLeaf, commissionLeaf)
		if err != nil {
			return err
		}
		defer clear(prepKey)
	}
	w, err := tier1writer.NewClient(tier1writer.ClientConfig{Endpoint: c.Writer.Endpoint, ServerLeafFingerprint: c.Writer.Pin, ExpectedLineageID: c.Writer.ExpectedLineageID}, wt)
	if err != nil {
		return err
	}
	defer w.Close()
	f, err := dirfence.NewClient(c.Fence.Endpoint, c.Fence.Pin, ft)
	if err != nil {
		return err
	}
	defer f.Close()
	if renew {
		if commission == nil || managedgarm.ValidateSupervisorFilePath(reviewPath) != nil {
			return lanebirth.ErrHeld
		}
		var review dircustody.HostCommissionRenewal
		if load(reviewPath, &review) != nil || c.Writer.Pin != review.WriterLeaf || c.Writer.ExpectedLineageID != "" && c.Writer.ExpectedLineageID != review.Lineage {
			return lanebirth.ErrHeld
		}
		scope := firstScope(c)
		boot, err := nativecapsule.CommissioningBootID(scope.HostIdentitySHA256)
		if err != nil {
			return lanebirth.ErrHeld
		}
		claim := dircustody.InitialHostCommission{Scope: scope, BootID: boot, ServerSPKI: commission.serverSPKI, ObserverLeaf: c.Commissioning.ObserverLeaf}
		if mode == "renew-commission-status" {
			status, err := dircustody.ReadHostCommissionRenewalStatus(ctx, c.StateDirectory, c.Storage.ReservationDir, c.HandoffDirectory, onboard, claim, review)
			if err != nil {
				return lanebirth.ErrHeld
			}
			return json.NewEncoder(os.Stdout).Encode(status)
		}
		renewHost, digest := dircustody.RenewHostCommission, review.Digest()
		if reboot {
			renewHost, digest = dircustody.RebootHostCommission, review.RebootDigest()
		}
		installed, err := renewHost(ctx, c.StateDirectory, c.Storage.ReservationDir, c.HandoffDirectory, onboard, claim, review, mode == "renew-commission-apply" || mode == "reboot-commission-apply")
		if err != nil {
			return lanebirth.ErrHeld
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Digest    string `json:"review_sha256"`
			Installed bool   `json:"installed"`
		}{digest, installed})
	}
	if !live {
		return nil
	}
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return errors.New("exactly one systemd Unix listener is required")
	}
	file := os.NewFile(3, "host-birth-unix")
	if file == nil {
		return lanebirth.ErrHeld
	}
	defer file.Close()
	l, err := net.FileListener(file)
	if err != nil {
		return err
	}
	defer l.Close()
	if _, ok := l.(*net.UnixListener); !ok {
		return lanebirth.ErrHeld
	}
	ready := func(ctx context.Context) error {
		if commission != nil {
			_, err := commission.inspect(ctx)
			return err
		}
		r := dircustody.CheckHostOnboarding(ctx, onboard)
		if !r.EligibleForSharedScaling {
			return fmt.Errorf("host onboarding held: %v", r.MissingItems)
		}
		return nil
	}
	platform := lanebirth.Platform{WriterPublicKey: terminalKey, PoolScoped: c.PoolScoped, Writer: w, Fence: f, RepositoryNumericID: c.RepositoryNumericID, Spec: dircustody.HostGenerationSpec{Onboarding: onboard, HandoffDirectory: c.HandoffDirectory, Platform: c.Platform, DeviceRegistry: c.DeviceRegistry, DevicePinRoot: c.DevicePinRoot, StateDirectory: c.StateDirectory, Storage: c.Storage, Policy: c.Policy, BaseCertificate: cert, BaseKey: key}, Prepare: dircustody.PrepareHostGeneration}
	observe, cancel := context.WithCancel(ctx)
	var observers sync.WaitGroup
	if prepKey != nil {
		platform.PrepareFromBacking = dircustody.PrepareHostGenerationFromBacking
		observers.Go(func() { platform.ObservePreparations(observe, prepKey, ready, commission.withdrawalReady) })
	}
	observers.Go(func() { platform.ObserveReleases(observe) })
	defer func() { cancel(); observers.Wait() }()
	return lanebirth.Serve(ctx, l, c.PeerUID, ready, platform.Birth)
}

func main() {
	var reviewPath string
	if len(os.Args) == 4 && (os.Args[1] == "reboot-commission" || os.Args[1] == "reboot-commission-apply" || os.Args[1] == "renew-commission" || os.Args[1] == "renew-commission-apply" || os.Args[1] == "renew-commission-status" || os.Args[1] == "inventory-recovery") && os.Args[3] != "" {
		reviewPath = os.Args[3]
	} else if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: capacity-dir-lane-birth renew-commission|renew-commission-status|renew-commission-apply|reboot-commission|reboot-commission-apply CONFIG REVIEW")
		fmt.Fprintln(os.Stderr, "usage: capacity-dir-lane-birth check|serve|commission|inventory-discover|inventory-check|inventory-check-unborn|inventory CONFIG")
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	if err := runBirth(ctx, os.Args[1], os.Args[2], reviewPath); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

const usage = "capacity-dir-custodian allocate|provision|preflight|status|serve [--allow-experimental-dir-platform-custody] CONFIG"

type configuration struct {
	LeaseOnly           string `json:"lease_client_spki_sha256,omitempty"`
	generation          *dircustody.HostGenerationEvidence
	GenerationSource    *dircustody.GenerationSource `json:"generation_source,omitempty"`
	EnableCustody       bool                         `json:"enable_custody"`
	Enrollment          dircustody.Enrollment        `json:"enrollment"`
	PlatformEnforcement *dircustody.PlatformConfig   `json:"platform_enforcement,omitempty"`
	Journal             string                       `json:"journal_directory"`
	Listen              string                       `json:"listen"`

	CommissionedPrivateAddress string `json:"commissioned_private_address,omitempty"`

	TLS             securefiles.TLSFiles      `json:"server_tls"`
	AnchorTLS       securefiles.TLSFiles      `json:"anchor_tls"`
	Anchor          writeranchor.ClientConfig `json:"anchor"`
	AnchorOwner     string                    `json:"anchor_client_spki_sha256"`
	OwnerClient     string                    `json:"owner_client_spki_sha256"`
	InventoryReader string                    `json:"inventory_reader_spki_sha256,omitempty"`
	ReaderClient    string                    `json:"reader_client_spki_sha256"`
	OwnerPublic     string                    `json:"owner_receipt_public_key_hex"`
	Enforcer        string                    `json:"enforcer_public_key_hex"`
	SigningSeed     string                    `json:"storage_receipt_seed_file"`
}

type preflightReport struct {
	Status           string                                  `json:"status"`
	EnableCustody    bool                                    `json:"enable_custody"`
	AllocationSHA    string                                  `json:"allocation_sha256,omitempty"`
	PolicyGeneration uint64                                  `json:"policy_generation,omitempty"`
	Platform         *dircustody.PlatformPreflightReport     `json:"platform,omitempty"`
	Headroom         *remotedisktelemetry.GuardedDirHeadroom `json:"headroom,omitempty"`
	HoldReasons      []string                                `json:"hold_reasons,omitempty"`
}

func decodeKey(raw []byte) ([]byte, error) {
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	key, err := hex.DecodeString(string(raw))
	if err != nil || len(key) != ed25519.SeedSize || hex.EncodeToString(key) != string(raw) || bytes.Equal(key, make([]byte, ed25519.SeedSize)) {
		return nil, dircustody.ErrHeld
	}
	return key, nil
}

func load(path string, dst *configuration) error {
	if managedgarm.ValidateSupervisorFilePath(path) != nil {
		return dircustody.ErrHeld
	}
	raw, err := securefiles.Read(path, 32768)
	if err != nil {
		return dircustody.ErrHeld
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var extra any
	if dec.Decode(dst) != nil || dec.Decode(&extra) != io.EOF {
		return dircustody.ErrHeld
	}
	return nil
}

func runPreflight(ctx context.Context, c configuration, out io.Writer) error {
	report := preflightReport{
		Status:           "observation_only",
		EnableCustody:    c.EnableCustody,
		AllocationSHA:    c.Enrollment.Allocation.Digest(),
		PolicyGeneration: c.Enrollment.PolicyGeneration,
	}
	if !dircustody.CommissionedAddressOK(c.Listen, c.CommissionedPrivateAddress) {
		report.HoldReasons = append(report.HoldReasons, "custody_listener_uncommissioned")
	}
	if !c.EnableCustody {
		report.HoldReasons = append(report.HoldReasons, "custody_disabled_in_config")
	}
	if c.Enrollment.PolicyGeneration == 0 {
		report.HoldReasons = append(report.HoldReasons, "policy_generation_missing")
	}
	if c.Anchor.ExpectedEpoch != c.Enrollment.InitialHead.Epoch ||
		c.AnchorOwner == c.OwnerClient || c.AnchorOwner == c.ReaderClient {
		report.HoldReasons = append(report.HoldReasons, "anchor_or_role_pin_mismatch")
	}
	if sample, err := remotedisktelemetry.ProbeGuardedDirAllocation(ctx, c.Enrollment.Allocation, c.Enrollment.Paths); err != nil {
		report.HoldReasons = append(report.HoldReasons, "allocation_probe_unverified")
	} else {
		report.Headroom = &sample
	}
	if c.PlatformEnforcement == nil {
		report.HoldReasons = append(report.HoldReasons, "platform_enforcement_unconfigured")
	} else {
		pr := dircustody.PreflightPlatform(ctx, *c.PlatformEnforcement, c.Enrollment)
		report.Platform = &pr
		if !pr.Ready {
			report.HoldReasons = append(report.HoldReasons, pr.HoldReasons...)
		}
	}
	if len(report.HoldReasons) == 0 {
		report.Status = "ready_for_platform_custody"
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func serve(ctx context.Context, c configuration, allowPlatformCustody bool) error {
	if !dircustody.CommissionedAddressOK(c.Listen, c.CommissionedPrivateAddress) || !c.EnableCustody || c.Anchor.ExpectedEpoch != c.Enrollment.InitialHead.Epoch ||
		c.AnchorOwner == c.OwnerClient || c.AnchorOwner == c.ReaderClient {
		return dircustody.ErrHeld
	}
	for _, p := range []string{c.TLS.CA, c.TLS.Certificate, c.TLS.Key, c.AnchorTLS.CA, c.AnchorTLS.Certificate, c.AnchorTLS.Key, c.SigningSeed} {
		if managedgarm.ValidateSupervisorFilePath(p) != nil {
			return dircustody.ErrHeld
		}
	}
	trust, err := securefiles.LoadTLS(c.TLS)
	if err != nil {
		return dircustody.ErrHeld
	}
	anchorTrust, err := securefiles.LoadTLS(c.AnchorTLS)
	if err != nil {
		return dircustody.ErrHeld
	}
	anchor, err := writeranchor.NewRetirementClient(c.Anchor, anchorTrust, writeranchor.RetirementEnrollment{
		Binding: c.Anchor.Binding, OwnerSPKISHA256: c.AnchorOwner, OwnerGeneration: c.Enrollment.Allocation.OwnerIncarnation,
	})
	if err != nil || !anchor.SeparateRoleKeys(trust.Certificates[0].Leaf) {
		return dircustody.ErrHeld
	}
	owner, ownerErr := decodeKey([]byte(c.OwnerPublic))
	enforcer, enforcerErr := decodeKey([]byte(c.Enforcer))
	raw, readErr := securefiles.Read(c.SigningSeed, 65)
	if ownerErr != nil || enforcerErr != nil || readErr != nil {
		return dircustody.ErrHeld
	}
	defer clear(raw)
	seed, err := decodeKey(raw)
	if err != nil {
		return dircustody.ErrHeld
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)

	var custodian *dircustody.Custodian
	if allowPlatformCustody {
		if c.PlatformEnforcement == nil {
			return dircustody.ErrPlatformBoundary
		}
		platform, err := dircustody.NewHostPlatform(ctx, *c.PlatformEnforcement, c.Enrollment)
		if err != nil {
			return err
		}
		defer platform.Close()
		custodian, err = dircustody.OpenWithPlatform(c.Enrollment, c.Journal, anchor, owner, enforcer, key, platform)
		if err != nil {
			return err
		}
	} else {
		custodian, err = dircustody.Open(c.Enrollment, c.Journal, anchor, owner, enforcer, key)
		if err != nil {
			return err
		}
	}
	if c.generation != nil {
		if err := custodian.BindGenerationEvidence(*c.generation); err != nil {
			return err
		}
	}
	server, err := dircustody.NewCommissionedInventoryAwareServer(c.Listen, c.CommissionedPrivateAddress, trust, custodian, c.OwnerClient, c.ReaderClient, c.InventoryReader, c.LeaseOnly)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServeTLS("", "") }()
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
			return nil
		}
		return dircustody.ErrHeld
	case <-ctx.Done():
		cut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(cut); err != nil {
			_ = server.Close()
			return dircustody.ErrHeld
		}
		<-done
		return nil
	}
}

func loadJSON(path string, dst any) error {
	if managedgarm.ValidateSupervisorFilePath(path) != nil {
		return dircustody.ErrHeld
	}
	raw, err := securefiles.Read(path, 32768)
	if err != nil {
		return dircustody.ErrHeld
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var extra any
	if dec.Decode(dst) != nil || dec.Decode(&extra) != io.EOF {
		return dircustody.ErrHeld
	}
	return nil
}

func runStatus(ctx context.Context, c configuration, out io.Writer) error {
	if c.Anchor.ExpectedEpoch != c.Enrollment.InitialHead.Epoch {
		return dircustody.ErrHeld
	}
	for _, p := range []string{c.AnchorTLS.CA, c.AnchorTLS.Certificate, c.AnchorTLS.Key, c.SigningSeed} {
		if managedgarm.ValidateSupervisorFilePath(p) != nil {
			return dircustody.ErrHeld
		}
	}
	anchorTrust, err := securefiles.LoadTLS(c.AnchorTLS)
	if err != nil {
		return dircustody.ErrHeld
	}
	anchor, err := writeranchor.NewRetirementClient(c.Anchor, anchorTrust, writeranchor.RetirementEnrollment{
		Binding: c.Anchor.Binding, OwnerSPKISHA256: c.AnchorOwner, OwnerGeneration: c.Enrollment.Allocation.OwnerIncarnation,
	})
	if err != nil {
		return dircustody.ErrHeld
	}
	owner, ownerErr := decodeKey([]byte(c.OwnerPublic))
	enforcer, enforcerErr := decodeKey([]byte(c.Enforcer))
	raw, readErr := securefiles.Read(c.SigningSeed, 65)
	if ownerErr != nil || enforcerErr != nil || readErr != nil {
		return dircustody.ErrHeld
	}
	defer clear(raw)
	seed, err := decodeKey(raw)
	if err != nil {
		return dircustody.ErrHeld
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	custodian, err := dircustody.Open(c.Enrollment, c.Journal, anchor, owner, enforcer, key)
	if err != nil {
		return err
	}
	st, err := custodian.Status(ctx)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(st)
}

func parseArgs(args []string) (sub string, allowPlatform bool, configPath string, ok bool) {
	if len(args) < 2 {
		return "", false, "", false
	}
	sub = args[0]
	switch sub {
	case "allocate", "provision", "preflight", "status":
		if len(args) != 2 {
			return "", false, "", false
		}
		return sub, false, args[1], true
	case "serve":
		if len(args) == 2 {
			return sub, false, args[1], true
		}
		if len(args) == 3 && args[1] == "--allow-experimental-dir-platform-custody" {
			return sub, true, args[2], true
		}
		return "", false, "", false
	default:
		return "", false, "", false
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	sub, allowPlatform, configPath, ok := parseArgs(args)
	if !ok || ctx.Err() != nil {
		return dircustody.ErrHeld
	}
	if sub != "preflight" && os.Geteuid() != 0 {
		return dircustody.ErrHeld
	}
	if sub == "allocate" {
		var spec dircustody.AllocateSpec
		if err := loadJSON(configPath, &spec); err != nil {
			return err
		}
		res, err := dircustody.AllocateStorage(ctx, spec)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	var cfg configuration
	if err := load(configPath, &cfg); err != nil {
		return err
	}
	// Reject an invalid listener before resolving generation custody or
	// creating any fenced enrollment. Non-serving commands do not bind.
	if sub == "serve" && !dircustody.CommissionedAddressOK(cfg.Listen, cfg.CommissionedPrivateAddress) {
		return dircustody.ErrHeld
	}
	if cfg.GenerationSource != nil && (sub == "preflight" || sub == "status") {
		e, err := cfg.GenerationSource.Current(ctx)
		if err != nil {
			return err
		}
		cfg, err = resolveGeneration(cfg, e)
		if err != nil {
			return err
		}
		cfg.Journal = filepath.Join(cfg.Journal, e.Result.Allocation.ID)
	}
	switch sub {
	case "provision":
		return dircustody.Provision(cfg.Journal, cfg.Enrollment)
	case "preflight":
		return runPreflight(ctx, cfg, out)
	case "status":
		return runStatus(ctx, cfg, out)
	default:
		if cfg.GenerationSource == nil {
			return serve(ctx, cfg, allowPlatform)
		}
		if !allowPlatform || !cfg.EnableCustody {
			return dircustody.ErrHeld
		}
		return cfg.GenerationSource.Run(ctx, func(ctx context.Context, e dircustody.HostGenerationEvidence) error {
			next, err := resolveGeneration(cfg, e)
			if err != nil {
				return err
			}
			next.Journal, err = dircustody.EnsureFencedCustodyEnrollment(cfg.Journal, next.Enrollment)
			if err != nil {
				return err
			}
			return serve(ctx, next, true)
		})
	}
}

func resolveGeneration(cfg configuration, e dircustody.HostGenerationEvidence) (configuration, error) {
	var err error
	next := cfg

	next.generation = &e
	next.Enrollment.InitialHead, err = cfg.GenerationSource.RetirementHead(e, cfg.Anchor.Binding, writeranchor.RetirementRoleStorage, cfg.Enrollment.InitialHead)
	if err != nil {
		return next, err
	}
	next.Anchor.ExpectedEpoch = next.Enrollment.InitialHead.Epoch
	next.Enrollment.Allocation = e.Result.Allocation
	next.Enrollment.Paths = e.Result.Paths
	next.Enrollment.PolicySHA256 = e.Result.ExclusionPolicySHA256
	next.PlatformEnforcement = &e.Platform
	return next, nil
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--help" || os.Args[1] == "-h") {
		fmt.Println(usage)
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

//go:build linux

// capacity-dir-exclusion-authority is the separately administered, separately
// keyed host storage-exclusion and policy-continuity authority for guarded
// Incus dir allocations. Its Ed25519 signing seed and durable journal live
// outside the controller rollback, writer, custodian, and runner trust domains.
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
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirfence"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

const usage = "capacity-dir-exclusion-authority provision|preflight|status|serve [--allow-experimental-dir-exclusion] PRIVATE_CONFIG"

type configuration struct {
	GenerationSource    *dircustody.GenerationSource   `json:"generation_source,omitempty"`
	EnableExclusion     bool                           `json:"enable_exclusion"`
	Enrollment          dircustody.ExclusionEnrollment `json:"enrollment"`
	PlatformEnforcement *dircustody.PlatformConfig     `json:"platform_enforcement,omitempty"`
	Journal             string                         `json:"journal_directory"`
	Listen              string                         `json:"listen"`
	TLS                 securefiles.TLSFiles           `json:"server_tls"`
	FenceEndpoint       string                         `json:"fence_endpoint"`
	FenceServerSPKI     string                         `json:"fence_spki_sha256"`
	FenceTLS            securefiles.TLSFiles           `json:"fence_tls"`
	OwnerClientSPKI     string                         `json:"owner_client_spki_sha256"`
	ReaderClientSPKI    string                         `json:"reader_client_spki_sha256"`
	OwnerPublicKeyHex   string                         `json:"owner_receipt_public_key_hex"`
	CustodianPublicHex  string                         `json:"custodian_public_key_hex"`
	EnforcerSeedFile    string                         `json:"enforcer_signing_seed_file"`
	InitialAnchorHead   writeranchor.Head              `json:"initial_anchor_head"`
}

type preflightReport struct {
	Status           string                              `json:"status"`
	EnableExclusion  bool                                `json:"enable_exclusion"`
	AllocationSHA256 string                              `json:"allocation_sha256,omitempty"`
	PolicyGeneration uint64                              `json:"policy_generation"`
	PolicySHA256     string                              `json:"policy_sha256,omitempty"`
	Platform         *dircustody.PlatformPreflightReport `json:"platform,omitempty"`
	FenceVerified    bool                                `json:"fence_verified"`
	HoldReasons      []string                            `json:"hold_reasons,omitempty"`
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
		EnableExclusion:  c.EnableExclusion,
		AllocationSHA256: c.Enrollment.Allocation.Digest(),
		PolicyGeneration: c.Enrollment.PolicyGeneration,
		PolicySHA256:     c.Enrollment.PolicySHA256,
	}
	if !c.EnableExclusion {
		report.HoldReasons = append(report.HoldReasons, "exclusion_authority_disabled_in_config")
	}
	if !c.Enrollment.Valid() {
		report.HoldReasons = append(report.HoldReasons, "invalid_exclusion_enrollment")
	}
	if c.OwnerClientSPKI == "" || c.ReaderClientSPKI == "" || c.OwnerClientSPKI == c.ReaderClientSPKI {
		report.HoldReasons = append(report.HoldReasons, "role_spki_pin_mismatch")
	}
	if c.OwnerPublicKeyHex == "" || c.CustodianPublicHex == "" || c.OwnerPublicKeyHex == c.CustodianPublicHex {
		report.HoldReasons = append(report.HoldReasons, "role_key_separation_invalid")
	}
	if c.PlatformEnforcement == nil {
		report.HoldReasons = append(report.HoldReasons, "platform_enforcement_unconfigured")
	} else {
		ce := dircustody.Enrollment{
			Allocation:       c.Enrollment.Allocation,
			Paths:            c.Enrollment.Paths,
			PolicyGeneration: c.Enrollment.PolicyGeneration,
			PolicySHA256:     c.Enrollment.PolicySHA256,
			InitialHead:      c.InitialAnchorHead,
		}
		pr := dircustody.PreflightPlatform(ctx, *c.PlatformEnforcement, ce)
		report.Platform = &pr
		if !pr.Ready {
			report.HoldReasons = append(report.HoldReasons, pr.HoldReasons...)
		}
	}
	if c.FenceEndpoint == "" || c.FenceServerSPKI == "" {
		report.HoldReasons = append(report.HoldReasons, "generation_fence_unconfigured")
	} else if fenceTrust, err := securefiles.LoadTLS(c.FenceTLS); err != nil {
		report.HoldReasons = append(report.HoldReasons, "generation_fence_tls_unreadable")
	} else if fc, err := dirfence.NewClient(c.FenceEndpoint, c.FenceServerSPKI, fenceTrust); err != nil {
		report.HoldReasons = append(report.HoldReasons, "generation_fence_client_invalid")
	} else {
		defer fc.Close()
		if fc.VerifyCurrent(ctx, c.Enrollment.Allocation) != nil {
			report.HoldReasons = append(report.HoldReasons, "generation_fence_unverified")
		} else {
			report.FenceVerified = true
		}
	}
	if len(report.HoldReasons) == 0 {
		report.Status = "ready_for_exclusion_authority"
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func serve(ctx context.Context, c configuration, allowExclusion bool) error {
	if !allowExclusion || !c.EnableExclusion || !c.Enrollment.Valid() || c.PlatformEnforcement == nil ||
		c.OwnerClientSPKI == c.ReaderClientSPKI {
		return dircustody.ErrHeld
	}
	for _, p := range []string{c.TLS.CA, c.TLS.Certificate, c.TLS.Key, c.FenceTLS.CA, c.FenceTLS.Certificate, c.FenceTLS.Key, c.EnforcerSeedFile} {
		if managedgarm.ValidateSupervisorFilePath(p) != nil {
			return dircustody.ErrHeld
		}
	}
	trust, err := securefiles.LoadTLS(c.TLS)
	if err != nil {
		return dircustody.ErrHeld
	}
	fenceTrust, err := securefiles.LoadTLS(c.FenceTLS)
	if err != nil {
		return dircustody.ErrHeld
	}
	fence, err := dirfence.NewClient(c.FenceEndpoint, c.FenceServerSPKI, fenceTrust)
	if err != nil {
		return dircustody.ErrHeld
	}
	defer fence.Close()

	ownerPub, ownerErr := decodeKey([]byte(c.OwnerPublicKeyHex))
	custPub, custErr := decodeKey([]byte(c.CustodianPublicHex))
	rawSeed, readErr := securefiles.Read(c.EnforcerSeedFile, 65)
	if ownerErr != nil || custErr != nil || readErr != nil {
		return dircustody.ErrHeld
	}
	defer clear(rawSeed)
	seed, err := decodeKey(rawSeed)
	if err != nil {
		return dircustody.ErrHeld
	}
	defer clear(seed)
	signing := ed25519.NewKeyFromSeed(seed)
	defer clear(signing)

	ce := dircustody.Enrollment{
		Allocation:       c.Enrollment.Allocation,
		Paths:            c.Enrollment.Paths,
		PolicyGeneration: c.Enrollment.PolicyGeneration,
		PolicySHA256:     c.Enrollment.PolicySHA256,
		InitialHead:      c.InitialAnchorHead,
	}
	var platform interface {
		Verify(context.Context) error
		Close() error
	}
	if c.GenerationSource != nil {
		observer := dircustody.ExclusionObserver{Config: *c.PlatformEnforcement, Enrollment: ce}
		if err := observer.Verify(ctx); err != nil {
			return err
		}
		platform = observer
	} else {
		platform, err = dircustody.NewHostPlatform(ctx, *c.PlatformEnforcement, ce)
		if err != nil {
			return err
		}
	}
	defer platform.Close()

	auth, err := dircustody.OpenExclusionAuthority(c.Enrollment, c.Journal, ownerPub, custPub, signing, platform, fence)
	if err != nil {
		return err
	}
	server, err := dircustody.NewExclusionServer(c.Listen, trust, auth, c.OwnerClientSPKI, c.ReaderClientSPKI)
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

func parseArgs(args []string) (sub string, allowExclusion bool, configPath string, ok bool) {
	if len(args) < 2 {
		return "", false, "", false
	}
	sub = args[0]
	switch sub {
	case "provision", "preflight", "status":
		if len(args) != 2 {
			return "", false, "", false
		}
		return sub, false, args[1], true
	case "serve":
		if len(args) == 2 {
			return sub, false, args[1], true
		}
		if len(args) == 3 && args[1] == "--allow-experimental-dir-exclusion" {
			return sub, true, args[2], true
		}
		return "", false, "", false
	default:
		return "", false, "", false
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	sub, allowExclusion, configPath, ok := parseArgs(args)
	if !ok || ctx.Err() != nil {
		return dircustody.ErrHeld
	}
	if sub != "preflight" && os.Geteuid() != 0 {
		return dircustody.ErrHeld
	}
	var cfg configuration
	if err := load(configPath, &cfg); err != nil {
		return err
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
	}
	switch sub {
	case "provision":
		return dircustody.ProvisionExclusion(cfg.Journal, cfg.Enrollment)
	case "preflight", "status":
		return runPreflight(ctx, cfg, out)
	default:
		if cfg.GenerationSource == nil {
			return serve(ctx, cfg, allowExclusion)
		}
		if !allowExclusion || !cfg.EnableExclusion {
			return dircustody.ErrHeld
		}
		return cfg.GenerationSource.Run(ctx, func(ctx context.Context, e dircustody.HostGenerationEvidence) error {
			next, err := resolveGeneration(cfg, e)
			if err != nil {
				return err
			}
			next.Journal, err = dircustody.EnsureFencedExclusionEnrollment(cfg.Journal, next.Enrollment)
			if err != nil {
				return err
			}
			return serve(ctx, next, true)
		})
	}
}

func resolveGeneration(cfg configuration, e dircustody.HostGenerationEvidence) (configuration, error) {
	next := cfg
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

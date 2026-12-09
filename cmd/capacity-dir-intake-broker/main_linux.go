//go:build linux

// capacity-dir-intake-broker is the default-off host-side mediating runner
// intake authority for guarded Incus dir scaling (#907).
//
// It mediates stock GitHub Actions JIT runner control-plane intake requests
// (CreateSession, GetMessage, AcquireJob, CompleteJob) through a durable,
// crash-safe, single-shot intake gate backed by an independent writeranchor
// store outside the writer restore domain.
//
// Boundary note: requires exclusive mediated guest egress (firewall blocking
// direct guest TCP 443 to GitHub + guest proxy/CA config in the controller-
// built runner image) and strict egress allowlisting so untrusted job code
// running under the runner UID cannot exfiltrate .credentials_rsaparams.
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
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

const usage = "capacity-dir-intake-broker provision|preflight|serve [--allow-experimental-dir-intake-broker] PRIVATE_CONFIG"

type configuration struct {
	EnableIntakeBroker     bool                                 `json:"enable_intake_broker"`
	MediatedEgressEnforced bool                                 `json:"mediated_egress_enforced"`
	AuthorityListen        string                               `json:"authority_listen"`
	ProxyListen            string                               `json:"proxy_listen"`
	StateDir               string                               `json:"state_directory"`
	AnchorPath             string                               `json:"anchor_journal"`
	AnchorBinding          writeranchor.Binding                 `json:"anchor_binding"`
	PinnedHead             writeranchor.Head                    `json:"pinned_head"`
	Enrollment             dirintake.BrokerEnrollment           `json:"enrollment"`
	AuthorityTLS           securefiles.TLSFiles                 `json:"authority_tls"`
	OwnerSPKI              string                               `json:"owner_spki_sha256"`
	ReaderSPKI             string                               `json:"reader_spki_sha256"`
	SigningSeedFile        string                               `json:"intake_signing_seed_file"`
	GitHubConfig           string                               `json:"github_config"`
	GitHubRepository       demandobserver.CIHealthRepositoryPin `json:"github_repository"`
}

type preflightReport struct {
	Status         string             `json:"status"`
	EnableBroker   bool               `json:"enable_intake_broker"`
	BrokerState    string             `json:"broker_state,omitempty"`
	AnchorHead     *writeranchor.Head `json:"anchor_head,omitempty"`
	HoldReasons    []string           `json:"hold_reasons,omitempty"`
	BoundaryNotice string             `json:"boundary_notice"`
}

func load(path string, dst *configuration) error {
	if managedgarm.ValidateSupervisorFilePath(path) != nil {
		return dirintake.ErrIntakeAuthorityUnavailable
	}
	raw, err := securefiles.Read(path, 65536)
	if err != nil {
		return dirintake.ErrIntakeAuthorityUnavailable
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		return dirintake.ErrIntakeAuthorityUnavailable
	}
	return nil
}

func validPrivateListen(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	n, pErr := strconv.ParseUint(port, 10, 16)
	ip := net.ParseIP(host)
	return err == nil && pErr == nil && n > 0 && ip != nil && (ip.IsLoopback() || ip.IsPrivate()) && strconv.FormatUint(n, 10) == port
}

func parseArgs(args []string) (sub string, allow bool, configPath string, ok bool) {
	if len(args) < 2 {
		return "", false, "", false
	}
	sub = args[0]
	switch sub {
	case "provision", "preflight":
		if len(args) != 2 {
			return "", false, "", false
		}
		return sub, false, args[1], true
	case "serve":
		if len(args) == 3 && args[1] == "--allow-experimental-dir-intake-broker" {
			return sub, true, args[2], true
		}
		return sub, false, "", false
	default:
		return "", false, "", false
	}
}

func runPreflight(ctx context.Context, cfg configuration, out io.Writer) error {
	report := preflightReport{
		Status:         "observation_only",
		EnableBroker:   cfg.EnableIntakeBroker,
		BoundaryNotice: "Requires exclusive mediated guest egress (no direct TCP 443 to GitHub) and strict egress allowlisting to prevent .credentials_rsaparams exfiltration.",
	}
	if !cfg.EnableIntakeBroker {
		report.HoldReasons = append(report.HoldReasons, "intake_broker_disabled_in_config")
	}
	if !cfg.MediatedEgressEnforced {
		report.HoldReasons = append(report.HoldReasons, "mediated_egress_not_commissioned")
	}
	if !cfg.Enrollment.Valid() {
		report.HoldReasons = append(report.HoldReasons, "invalid_broker_enrollment")
	}
	if !validPrivateListen(cfg.AuthorityListen) || !validPrivateListen(cfg.ProxyListen) || cfg.AuthorityListen == cfg.ProxyListen {
		report.HoldReasons = append(report.HoldReasons, "invalid_listener_addresses")
	}
	if cfg.OwnerSPKI == "" || cfg.ReaderSPKI == "" || cfg.OwnerSPKI == cfg.ReaderSPKI {
		report.HoldReasons = append(report.HoldReasons, "distinct_role_spki_pins_required")
	}
	if cfg.GitHubConfig == "" || cfg.GitHubRepository.GarmID == "" || cfg.GitHubRepository.GitHubID <= 0 {
		report.HoldReasons = append(report.HoldReasons, "github_completion_verifier_unconfigured")
	}
	state, head, err := dirintake.PreflightBroker(ctx, cfg.StateDir, cfg.AnchorPath, cfg.AnchorBinding, cfg.PinnedHead)
	if err != nil {
		report.HoldReasons = append(report.HoldReasons, "broker_store_unverified")
	} else {
		report.BrokerState = state
		report.AnchorHead = &head
		if state == dirintake.BrokerStateAmbiguousHeld || state == dirintake.BrokerStateConflictHeld {
			report.HoldReasons = append(report.HoldReasons, "broker_state_"+state)
		}
	}
	if len(report.HoldReasons) == 0 {
		report.Status = "ready"
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func decodeSeed(path string) (ed25519.PrivateKey, error) {
	raw, err := securefiles.Read(path, 65)
	if err != nil {
		return nil, dirintake.ErrIntakeAuthorityUnavailable
	}
	defer clear(raw)
	trimmed := bytes.TrimSuffix(raw, []byte("\n"))
	seed, err := hex.DecodeString(string(trimmed))
	if err != nil || len(seed) != ed25519.SeedSize || hex.EncodeToString(seed) != string(trimmed) || bytes.Equal(seed, make([]byte, ed25519.SeedSize)) {
		clear(seed)
		return nil, dirintake.ErrIntakeAuthorityUnavailable
	}
	key := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	return key, nil
}

func serve(ctx context.Context, cfg configuration) error {
	if !cfg.EnableIntakeBroker || !cfg.MediatedEgressEnforced ||
		!validPrivateListen(cfg.AuthorityListen) || !validPrivateListen(cfg.ProxyListen) ||
		cfg.AuthorityListen == cfg.ProxyListen {
		return dirintake.ErrIntakeAuthorityUnavailable
	}
	for _, p := range []string{cfg.AnchorPath, cfg.AuthorityTLS.CA, cfg.AuthorityTLS.Certificate, cfg.AuthorityTLS.Key, cfg.SigningSeedFile, cfg.GitHubConfig} {
		if managedgarm.ValidateSupervisorFilePath(p) != nil {
			return dirintake.ErrIntakeAuthorityUnavailable
		}
	}
	authTLS, err := securefiles.LoadTLS(cfg.AuthorityTLS)
	if err != nil {
		return dirintake.ErrIntakeAuthorityUnavailable
	}
	signer, err := decodeSeed(cfg.SigningSeedFile)
	if err != nil {
		return err
	}
	defer clear(signer)

	demand, err := demandobserver.Load(cfg.GitHubConfig)
	if err != nil {
		return dirintake.ErrIntakeAuthorityUnavailable
	}
	ghSource, err := demandobserver.NewCIHealthSource(demand, demandobserver.CIHealthInput{
		Enabled:      true,
		Repositories: []demandobserver.CIHealthRepositoryPin{cfg.GitHubRepository},
	})
	if err != nil {
		return dirintake.ErrIntakeAuthorityUnavailable
	}
	defer ghSource.Close()

	broker, err := dirintake.OpenBroker(ctx, dirintake.BrokerConfig{
		Enrollment:    cfg.Enrollment,
		StateDir:      cfg.StateDir,
		AnchorPath:    cfg.AnchorPath,
		AnchorBinding: cfg.AnchorBinding,
		PinnedHead:    cfg.PinnedHead,
		Signer:        signer,
		VerifyJob: func(checkCtx context.Context, target admission.GuardedDirDrainTarget) error {
			if err := ghSource.VerifyExactGuardedDirCompletion(checkCtx, target); err != nil {
				return dirintake.ErrIntakePending
			}
			return nil
		},
	})
	if err != nil {
		return err
	}
	defer broker.Close()

	authSrv, err := dirintake.NewAuthorityServer(cfg.AuthorityListen, authTLS, broker, cfg.OwnerSPKI, cfg.ReaderSPKI)
	if err != nil {
		return err
	}
	proxySrv := &http.Server{
		Addr:              cfg.ProxyListen,
		Handler:           broker.ProxyHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       75 * time.Second,
		WriteTimeout:      75 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    16384,
	}
	proxySrv.SetKeepAlivesEnabled(false)

	done := make(chan error, 2)
	go func() { done <- authSrv.ListenAndServeTLS("", "") }()
	go func() { done <- proxySrv.ListenAndServe() }()

	select {
	case err := <-done:
		cut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = authSrv.Shutdown(cut)
		_ = proxySrv.Shutdown(cut)
		cancel()
		if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
			return nil
		}
		return dirintake.ErrIntakeAuthorityUnavailable
	case <-ctx.Done():
		cut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = authSrv.Shutdown(cut)
		_ = proxySrv.Shutdown(cut)
		<-done
		<-done
		return nil
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	sub, allow, cfgPath, ok := parseArgs(args)
	if !ok || ctx.Err() != nil {
		return dirintake.ErrIntakeAuthorityUnavailable
	}
	if sub != "preflight" && os.Geteuid() != 0 {
		return dirintake.ErrIntakeAuthorityUnavailable
	}
	var cfg configuration
	if err := load(cfgPath, &cfg); err != nil {
		return err
	}
	switch sub {
	case "provision":
		head, err := dirintake.ProvisionBroker(ctx, cfg.StateDir, cfg.AnchorPath, cfg.AnchorBinding, cfg.Enrollment)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(head)
	case "preflight":
		return runPreflight(ctx, cfg, out)
	default:
		if !allow {
			return dirintake.ErrIntakeAuthorityUnavailable
		}
		return serve(ctx, cfg)
	}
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

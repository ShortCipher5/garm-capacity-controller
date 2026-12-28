//go:build linux

// capacity-dir-intake-broker is the default-off host-side mediating runner
// intake authority for guarded Incus dir scaling (#907).
//
// It mediates stock GitHub Actions JIT runner control-plane intake requests
// (CreateSession, GetMessage, AcquireJob, CompleteJob) over per-runner
// Name-Constrained TLS CONNECT tunnels through a durable, crash-safe,
// single-shot intake gate backed by an independent writeranchor store outside
// the writer restore domain.
//
// Scope & lane separation:
//   - Controlled test lane (`controlled_test_lane`) ONLY, restricted to
//     explicitly pinned numeric workflow IDs.
//   - Arbitrary shared-CI workflows (`shared_ci_arbitrary_workflows`) are
//     refused because stock actions/runner shares UID 1001 between
//     Runner.Listener and job steps (.credentials_rsaparams).
//   - Requires independently enforced continuous no-direct-path egress and a
//     narrowly scoped Name-Constrained mediation CA; preflight and serve hold
//     closed whenever mediation cannot be proven.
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
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"golang.org/x/sys/unix"
)

const usage = "capacity-dir-intake-broker provision|provision-ca|preflight|serve [--allow-experimental-dir-intake-broker] PRIVATE_CONFIG"

type capsuleSettlementConfig struct {
	Endpoint   string               `json:"endpoint"`
	ServerSPKI string               `json:"server_spki_sha256"`
	TLS        securefiles.TLSFiles `json:"tls"`
}

type capsuleRelayConfig struct {
	Settlement   *capsuleSettlementConfig `json:"settlement,omitempty"`
	Listen       string                   `json:"listen"`
	TLS          securefiles.TLSFiles     `json:"tls"`
	GuardianSPKI string                   `json:"guardian_spki_sha256"`
}

type configuration struct {
	GenerationSource       *dircustody.GenerationSource         `json:"generation_source,omitempty"`
	GenerationContinuity   *dircapsule.GenerationContinuity     `json:"generation_continuity,omitempty"`
	EnableIntakeBroker     bool                                 `json:"enable_intake_broker"`
	MediatedEgressEnforced bool                                 `json:"mediated_egress_enforced"`
	AuthorityListen        string                               `json:"authority_listen"`
	CapsuleRelay           *capsuleRelayConfig                  `json:"capsule_relay,omitempty"`
	ProxyListen            string                               `json:"proxy_listen"`
	MediationCACertFile    string                               `json:"mediation_ca_cert_file"`
	MediationCAKeyFile     string                               `json:"mediation_ca_key_file"`
	StateDir               string                               `json:"state_directory"`
	AnchorPath             string                               `json:"anchor_journal"`
	AnchorBinding          writeranchor.Binding                 `json:"anchor_binding"`
	PinnedHead             writeranchor.Head                    `json:"pinned_head"`
	Enrollment             dirintake.BrokerEnrollment           `json:"enrollment"`
	AuthorityTLS           securefiles.TLSFiles                 `json:"authority_tls"`
	OwnerSPKI              string                               `json:"owner_spki_sha256"`
	ReaderSPKI             string                               `json:"reader_spki_sha256"`
	CommissionerSPKI       string                               `json:"commissioner_spki_sha256,omitempty"`
	SigningSeedFile        string                               `json:"intake_signing_seed_file"`
	ContinuityAuthority    *dirintake.ContinuityEndpoint        `json:"continuity_authority,omitempty"`
	GitHubConfig           string                               `json:"github_config"`
	GitHubRepository       demandobserver.CIHealthRepositoryPin `json:"github_repository"`
}

type preflightReport struct {
	Status                  string             `json:"status"`
	EnableBroker            bool               `json:"enable_intake_broker"`
	RunnerRelease           string             `json:"runner_release,omitempty"`
	RunnerArch              string             `json:"runner_arch,omitempty"`
	RunnerArchiveSHA256     string             `json:"runner_archive_sha256,omitempty"`
	ProtocolProfile         string             `json:"protocol_profile,omitempty"`
	WorkflowLane            string             `json:"workflow_lane,omitempty"`
	MediationCAVerified     bool               `json:"mediation_ca_verified"`
	EgressSnapshotHealthy   bool               `json:"egress_snapshot_healthy"`
	ContinuityConfigured    bool               `json:"continuity_authority_configured"`
	ContinuityRequired      bool               `json:"continuity_required"`
	DynamicCommission       bool               `json:"dynamic_commission"`
	RegistrationEligible    bool               `json:"registration_eligible"`
	RuntimeEligible         bool               `json:"runtime_eligible"`
	InventoryComplete       bool               `json:"inventory_complete"`
	LiveAssignmentCertified bool               `json:"live_assignment_certified"`
	RegistrationNotAfter    string             `json:"registration_not_after,omitempty"`
	RuntimeNotAfter         string             `json:"runtime_not_after,omitempty"`
	GitHubServedRelease     string             `json:"github_served_release,omitempty"`
	BrokerState             string             `json:"broker_state,omitempty"`
	AnchorHead              *writeranchor.Head `json:"anchor_head,omitempty"`
	HoldReasons             []string           `json:"hold_reasons,omitempty"`
	BoundaryNotice          string             `json:"boundary_notice"`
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
	case "provision", "provision-ca", "preflight":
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

func loadMediationCAFromConfig(cfg configuration) (*dirintake.MediationCA, error) {
	if cfg.MediationCACertFile == "" || cfg.MediationCAKeyFile == "" || cfg.Enrollment.MediationCASHA256 == "" {
		return nil, dirintake.ErrIntakeConflict
	}
	if managedgarm.ValidateSupervisorFilePath(cfg.MediationCACertFile) != nil ||
		managedgarm.ValidateSupervisorFilePath(cfg.MediationCAKeyFile) != nil {
		return nil, dirintake.ErrIntakeConflict
	}
	return readPinnedMediationCA(cfg)
}

// The caller must establish trusted supervisor paths before reading either file.
func readPinnedMediationCA(cfg configuration) (*dirintake.MediationCA, error) {
	certPEM, err := os.ReadFile(cfg.MediationCACertFile)
	if err != nil || len(certPEM) == 0 || len(certPEM) > 16384 {
		return nil, dirintake.ErrIntakeConflict
	}
	keyPEM, err := securefiles.Read(cfg.MediationCAKeyFile, 16384)
	if err != nil {
		return nil, dirintake.ErrIntakeConflict
	}
	defer clear(keyPEM)
	return dirintake.LoadMediationCA(certPEM, keyPEM, cfg.Enrollment.MediationCASHA256)
}

func verifyNoDirectPathForConfig(ctx context.Context, cfg configuration, reader dirintake.NFTTableReader) error {
	if cfg.Enrollment.NoDirectPathEgress == nil || !cfg.Enrollment.NoDirectPathEgress.Valid() {
		return dirintake.ErrMediatedEgressUnproven
	}
	wantProxy := net.JoinHostPort(cfg.Enrollment.NoDirectPathEgress.HostTransitIP, strconv.Itoa(int(cfg.Enrollment.NoDirectPathEgress.BrokerPort)))
	if cfg.ProxyListen != wantProxy {
		return dirintake.ErrMediatedEgressUnproven
	}
	return dirintake.VerifyNoDirectPathNFTables(ctx, *cfg.Enrollment.NoDirectPathEgress, reader)
}

type eligibilityChecker func(ctx context.Context, cfg configuration) (demandrepair.RunnerEligibilityReport, error)

func defaultEligibilityCheck(ctx context.Context, cfg configuration) (demandrepair.RunnerEligibilityReport, error) {
	if cfg.GitHubConfig == "" || cfg.GitHubRepository.GarmID == "" || cfg.GitHubRepository.GitHubID <= 0 {
		return demandrepair.RunnerEligibilityReport{HoldReasons: []string{"github_completion_verifier_unconfigured"}}, dirintake.ErrIntakeAuthorityUnavailable
	}
	if managedgarm.ValidateSupervisorFilePath(cfg.GitHubConfig) != nil {
		return demandrepair.RunnerEligibilityReport{HoldReasons: []string{"github_config_path_untrusted"}}, dirintake.ErrIntakeAuthorityUnavailable
	}
	demand, err := demandobserver.Load(cfg.GitHubConfig)
	if err != nil {
		return demandrepair.RunnerEligibilityReport{HoldReasons: []string{"github_config_load_failed"}}, err
	}
	ghSource, err := demandobserver.NewCIHealthSource(demand, demandobserver.CIHealthInput{
		Enabled:      true,
		Repositories: []demandobserver.CIHealthRepositoryPin{cfg.GitHubRepository},
	})
	if err != nil {
		return demandrepair.RunnerEligibilityReport{HoldReasons: []string{"github_eligibility_source_unavailable"}}, err
	}
	defer ghSource.Close()
	return ghSource.VerifyGuardedDirRunnerEligibility(ctx, cfg.GitHubRepository.GarmID, demandrepair.RunnerEligibilityQuery{
		RunnerRelease:         cfg.Enrollment.RunnerRelease,
		RunnerArch:            cfg.Enrollment.RunnerArch,
		ExpectedArchiveSHA256: cfg.Enrollment.RunnerArchiveSHA256,
		AllowedWorkflowIDs:    cfg.Enrollment.AllowedWorkflowIDs,
		RunnerID:              cfg.Enrollment.RunnerID,
		RunnerName:            cfg.Enrollment.RunnerName,
		RequireExactRunnerID:  cfg.Enrollment.RunnerID > 0,
	})
}

func runPreflight(ctx context.Context, cfg configuration, nftReader dirintake.NFTTableReader, checkEligibility eligibilityChecker, out io.Writer) error {
	return preflightWithMediationLoader(ctx, cfg, nftReader, checkEligibility, loadMediationCAFromConfig, out)
}

func preflightWithMediationLoader(ctx context.Context, cfg configuration, nftReader dirintake.NFTTableReader, checkEligibility eligibilityChecker, loadCA func(configuration) (*dirintake.MediationCA, error), out io.Writer) error {
	report := preflightReport{
		Status:                  "observation_only",
		EnableBroker:            cfg.EnableIntakeBroker,
		RunnerRelease:           cfg.Enrollment.RunnerRelease,
		RunnerArch:              cfg.Enrollment.RunnerArch,
		RunnerArchiveSHA256:     cfg.Enrollment.RunnerArchiveSHA256,
		ProtocolProfile:         cfg.Enrollment.ProtocolProfile,
		WorkflowLane:            cfg.Enrollment.WorkflowLane,
		ContinuityRequired:      cfg.Enrollment.RequireContinuity,
		DynamicCommission:       cfg.Enrollment.AllowDynamicCommission,
		LiveAssignmentCertified: false,
		BoundaryNotice:          "Controlled test lane only (pinned actions/runner " + protectedboot.PinnedRunnerRelease + " + pinned workflows). Preflight checks configuration and sampled diagnostics; it cannot certify an egress interval or live assignment; unknown runner versions and arbitrary shared-CI workflows remain held.",
	}
	if !cfg.EnableIntakeBroker {
		report.HoldReasons = append(report.HoldReasons, "intake_broker_disabled_in_config")
	}
	if !cfg.MediatedEgressEnforced {
		report.HoldReasons = append(report.HoldReasons, "mediated_egress_not_commissioned")
	}
	if err := cfg.Enrollment.Validate(); err != nil {
		switch {
		case errors.Is(err, protectedboot.ErrCredentialIsolationRequired):
			report.HoldReasons = append(report.HoldReasons, "arbitrary_workflows_require_listener_worker_credential_isolation")
		case errors.Is(err, protectedboot.ErrUnapprovedRunnerRelease):
			report.HoldReasons = append(report.HoldReasons, "unapproved_runner_release")
		default:
			report.HoldReasons = append(report.HoldReasons, "invalid_broker_enrollment")
		}
	}
	if !validPrivateListen(cfg.AuthorityListen) || !validPrivateListen(cfg.ProxyListen) || cfg.AuthorityListen == cfg.ProxyListen {
		report.HoldReasons = append(report.HoldReasons, "invalid_listener_addresses")
	}
	if _, err := loadCA(cfg); err != nil {
		report.HoldReasons = append(report.HoldReasons, "mediation_ca_unverified")
	} else {
		report.MediationCAVerified = true
	}
	report.EgressSnapshotHealthy = verifyNoDirectPathForConfig(ctx, cfg, nftReader) == nil
	if !cfg.Enrollment.RequireContinuity || cfg.ContinuityAuthority == nil || !cfg.ContinuityAuthority.Pin.Valid() {
		report.HoldReasons = append(report.HoldReasons, "independent_egress_continuity_authority_unconfigured")
	} else {
		report.ContinuityConfigured = true
	}
	if cfg.OwnerSPKI == "" || cfg.ReaderSPKI == "" || cfg.OwnerSPKI == cfg.ReaderSPKI {
		report.HoldReasons = append(report.HoldReasons, "distinct_role_spki_pins_required")
	}
	if cfg.GitHubConfig == "" || cfg.GitHubRepository.GarmID == "" || cfg.GitHubRepository.GitHubID <= 0 {
		report.HoldReasons = append(report.HoldReasons, "github_completion_verifier_unconfigured")
	} else {
		if checkEligibility == nil {
			checkEligibility = defaultEligibilityCheck
		}
		elig, eligErr := checkEligibility(ctx, cfg)
		report.RegistrationEligible = elig.RegistrationEligible
		report.RuntimeEligible = elig.RuntimeEligible
		report.InventoryComplete = elig.InventoryComplete
		if !elig.RegistrationNotAfter.IsZero() {
			report.RegistrationNotAfter = elig.RegistrationNotAfter.UTC().Format(time.RFC3339)
		}
		if !elig.RuntimeNotAfter.IsZero() {
			report.RuntimeNotAfter = elig.RuntimeNotAfter.UTC().Format(time.RFC3339)
		}
		report.GitHubServedRelease = elig.GitHubServedRelease
		if eligErr != nil || !elig.RegistrationEligible || !elig.RuntimeEligible {
			if len(elig.HoldReasons) > 0 {
				report.HoldReasons = append(report.HoldReasons, elig.HoldReasons...)
			} else {
				if !elig.RegistrationEligible {
					report.HoldReasons = append(report.HoldReasons, "registration_eligibility_unverified")
				}
				if !elig.RuntimeEligible {
					report.HoldReasons = append(report.HoldReasons, "runtime_eligibility_unverified")
				}
			}
		}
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

func provisionCA(cfg configuration, out io.Writer) error {
	label := cfg.Enrollment.RunnerName
	if label == "" && cfg.Enrollment.AllowDynamicCommission && cfg.Enrollment.Allocation.Valid() {
		label = "alloc-" + cfg.Enrollment.Allocation.Digest()[:16]
	}
	if cfg.MediationCACertFile == "" || cfg.MediationCAKeyFile == "" || label == "" {
		return dirintake.ErrIntakeConflict
	}
	if managedgarm.ValidateSupervisorFilePath(cfg.MediationCACertFile) != nil ||
		managedgarm.ValidateSupervisorFilePath(cfg.MediationCAKeyFile) != nil {
		return dirintake.ErrIntakeConflict
	}
	certPEM, keyPEM, shaHex, err := dirintake.GenerateMediationCA(label, 12*time.Hour)
	if err != nil {
		return err
	}
	defer clear(keyPEM)
	if err := writeExclusiveFile(cfg.MediationCAKeyFile, keyPEM, 0600); err != nil {
		return err
	}
	if err := writeExclusiveFile(cfg.MediationCACertFile, certPEM, 0444); err != nil {
		_ = os.Remove(cfg.MediationCAKeyFile)
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]string{
		"mediation_ca_cert_file": cfg.MediationCACertFile,
		"mediation_ca_sha256":    shaHex,
	})
}

func writeExclusiveFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, wErr := f.Write(data)
	sErr := f.Sync()
	cErr := f.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = os.Remove(path)
		return dirintake.ErrIntakeAuthorityUnavailable
	}
	return os.Chmod(path, perm)
}

func isolatedCapsuleRelayProcess() bool {
	if os.Getpid() != 1 {
		return false
	}
	noNewPrivileges, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil || noNewPrivileges != 1 {
		return false
	}
	// The same-UID broker must not gain host mount, network or process
	// authority. The disposable unit's private PID namespace and empty
	// bounding set are prerequisites for hiding the authority from it.
	for _, cap := range []uintptr{unix.CAP_SYS_ADMIN, unix.CAP_SYS_PTRACE, unix.CAP_NET_ADMIN, unix.CAP_DAC_OVERRIDE, unix.CAP_DAC_READ_SEARCH} {
		bounded, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, cap, 0, 0, 0)
		if err != nil || bounded != 0 {
			return false
		}
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err == nil {
		unix.Close(fd)
		return false
	}
	return errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)
}

func serve(ctx context.Context, cfg configuration) error {
	return serveWithCA(ctx, cfg, loadMediationCAFromConfig)
}
func serveWithCA(ctx context.Context, cfg configuration, loadCA func(configuration) (*dirintake.MediationCA, error)) error {
	if !cfg.EnableIntakeBroker || !cfg.MediatedEgressEnforced ||
		!validPrivateListen(cfg.AuthorityListen) || !validPrivateListen(cfg.ProxyListen) ||
		cfg.AuthorityListen == cfg.ProxyListen {
		return dirintake.ErrIntakeAuthorityUnavailable
	}
	if err := cfg.Enrollment.Validate(); err != nil {
		return err
	}
	mediationCA, err := loadCA(cfg)
	if err != nil {
		return err
	}
	// The paused authority authenticates this listener before release. The
	// disposable broker must open uncommissioned so neither side waits on
	// the other's startup proof.
	if cfg.CapsuleRelay != nil && (!cfg.Enrollment.AllowDynamicCommission || cfg.Enrollment.RunnerID != 0) {
		return dirintake.ErrIntakeConflict
	}
	if cfg.CapsuleRelay != nil && !isolatedCapsuleRelayProcess() {
		return fmt.Errorf("capsule relay requires the disposable broker PID and capability isolation: %w", dirintake.ErrIntakeAuthorityUnavailable)
	}
	if !cfg.Enrollment.RequireContinuity || cfg.ContinuityAuthority == nil ||
		cfg.Enrollment.NoDirectPathEgress == nil ||
		(cfg.Enrollment.ProxyURL != "" && cfg.Enrollment.ProxyURL != "http://"+cfg.ProxyListen) ||
		cfg.ProxyListen != net.JoinHostPort(cfg.Enrollment.NoDirectPathEgress.HostTransitIP, strconv.Itoa(int(cfg.Enrollment.NoDirectPathEgress.BrokerPort))) {
		return dirintake.ErrContinuityBroken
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

	brokerCfg := dirintake.BrokerConfig{
		Enrollment:    cfg.Enrollment,
		StateDir:      cfg.StateDir,
		AnchorPath:    cfg.AnchorPath,
		AnchorBinding: cfg.AnchorBinding,
		PinnedHead:    cfg.PinnedHead,
		Signer:        signer,
		MediationCA:   mediationCA,
		VerifyJob: func(checkCtx context.Context, target admission.GuardedDirDrainTarget) error {
			if err := ghSource.VerifyExactGuardedDirCompletion(checkCtx, target); err != nil {
				return dirintake.ErrIntakePending
			}
			return nil
		},
	}

	if cfg.Enrollment.Allocation.StorageLayout == nativeidentity.DirCapsuleLayout {
		if cfg.CapsuleRelay == nil || cfg.CapsuleRelay.Settlement == nil || !cfg.Enrollment.RequireLocalSettlement {
			return dirintake.ErrIntakeAuthorityUnavailable
		}
		settlement := cfg.CapsuleRelay.Settlement
		for _, path := range []string{settlement.TLS.CA, settlement.TLS.Certificate, settlement.TLS.Key} {
			if managedgarm.ValidateSupervisorFilePath(path) != nil {
				return dirintake.ErrIntakeAuthorityUnavailable
			}
		}
		trust, err := securefiles.LoadTLS(settlement.TLS)
		if err != nil {
			return err
		}
		client, err := dircapsule.NewAttachmentClient(settlement.Endpoint, settlement.ServerSPKI, trust)
		if err != nil {
			return err
		}
		defer client.Close()
		brokerCfg.LocalObserver = client.ReadSettlement
	}

	for _, path := range []string{cfg.ContinuityAuthority.TLS.CA, cfg.ContinuityAuthority.TLS.Certificate, cfg.ContinuityAuthority.TLS.Key} {
		if managedgarm.ValidateSupervisorFilePath(path) != nil {
			return dirintake.ErrContinuityBroken
		}
	}
	authority, err := cfg.ContinuityAuthority.Open(dirintake.TLSServerPin(authTLS))
	if err != nil {
		return err
	}
	defer authority.Close()
	brokerCfg.Continuity = authority.Read
	brokerCfg.ContinuityPin = cfg.ContinuityAuthority.Pin

	broker, err := dirintake.OpenBroker(ctx, brokerCfg)
	if err != nil {
		return err
	}
	defer broker.Close()

	authSrv, err := dirintake.NewAuthorityServerWithRoles(cfg.AuthorityListen, authTLS, broker, dirintake.AuthorityRoles{
		OwnerSPKI:        cfg.OwnerSPKI,
		ReaderSPKI:       cfg.ReaderSPKI,
		CommissionerSPKI: cfg.CommissionerSPKI,
	})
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
	var capsuleRelay net.Listener
	if cfg.CapsuleRelay != nil {
		if !validPrivateListen(cfg.CapsuleRelay.Listen) || cfg.CapsuleRelay.Listen == cfg.AuthorityListen || cfg.CapsuleRelay.Listen == cfg.ProxyListen {
			return dirintake.ErrIntakeAuthorityUnavailable
		}
		for _, path := range []string{cfg.CapsuleRelay.TLS.CA, cfg.CapsuleRelay.TLS.Certificate, cfg.CapsuleRelay.TLS.Key} {
			if managedgarm.ValidateSupervisorFilePath(path) != nil {
				return dirintake.ErrIntakeAuthorityUnavailable
			}
		}
		relayTLS, err := securefiles.LoadTLS(cfg.CapsuleRelay.TLS)
		if err != nil {
			return err
		}
		if dirintake.TLSServerPin(relayTLS) == dirintake.TLSServerPin(authTLS) ||
			cfg.CapsuleRelay.GuardianSPKI == dirintake.TLSServerPin(authTLS) ||
			cfg.CapsuleRelay.GuardianSPKI == cfg.OwnerSPKI || cfg.CapsuleRelay.GuardianSPKI == cfg.ReaderSPKI ||
			cfg.CapsuleRelay.GuardianSPKI == cfg.CommissionerSPKI {
			return dirintake.ErrIntakeAuthorityUnavailable
		}
		listener, err := net.Listen("tcp", cfg.CapsuleRelay.Listen)
		if err != nil {
			return err
		}
		defer listener.Close()
		capsuleRelay, err = dirintake.NewBrokerRelayListener(listener, relayTLS, cfg.CapsuleRelay.GuardianSPKI)
		if err != nil {
			return err
		}
		defer capsuleRelay.Close()
	}
	proxySrv.SetKeepAlivesEnabled(false)

	done := make(chan error, 2)
	go func() { done <- authSrv.ListenAndServeTLS("", "") }()
	go func() {
		if capsuleRelay != nil {
			done <- proxySrv.Serve(capsuleRelay)
			return
		}
		done <- proxySrv.ListenAndServe()
	}()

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
	if cfg.GenerationSource != nil && sub == "preflight" {
		e, err := cfg.GenerationSource.Current(ctx)
		if err != nil {
			return err
		}
		cfg, err = resolveGeneration(cfg, e)
		if err != nil {
			return err
		}
		a := e.Result.Allocation
		cfg.StateDir = filepath.Join(cfg.StateDir, a.ID)
		anchor := filepath.Join(filepath.Dir(cfg.AnchorPath), a.ID)
		cfg.AnchorPath = filepath.Join(anchor, filepath.Base(cfg.AnchorPath))
		ca, err := dirintake.GenerationMediationCA(anchor, a.Digest(), false)
		if err != nil {
			return err
		}
		cfg.Enrollment.MediationCASHA256 = ca.SHA256()
		_, cfg.PinnedHead, err = dirintake.PreflightBroker(ctx, cfg.StateDir, cfg.AnchorPath, cfg.AnchorBinding, writeranchor.Head{})
		if err != nil {
			return err
		}
		return preflightWithMediationLoader(ctx, cfg, dirintake.DefaultNFTTableReader, defaultEligibilityCheck, func(configuration) (*dirintake.MediationCA, error) { return ca, nil }, out)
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
	case "provision-ca":
		return provisionCA(cfg, out)
	case "preflight":
		return runPreflight(ctx, cfg, dirintake.DefaultNFTTableReader, defaultEligibilityCheck, out)
	default:
		if !allow {
			return dirintake.ErrIntakeAuthorityUnavailable
		}
		if cfg.GenerationSource == nil {
			return serve(ctx, cfg)
		}
		if !cfg.EnableIntakeBroker || !cfg.MediatedEgressEnforced || cfg.CapsuleRelay == nil || !isolatedCapsuleRelayProcess() || cfg.GenerationContinuity == nil || cfg.ContinuityAuthority == nil || !cfg.Enrollment.AllowDynamicCommission || !cfg.Enrollment.RequireContinuity || cfg.Enrollment.RunnerID != 0 || cfg.Enrollment.RunnerName != "" {
			return dirintake.ErrIntakeConflict
		}
		return cfg.GenerationSource.Run(ctx, func(ctx context.Context, e dircustody.HostGenerationEvidence) error {
			next, err := resolveGeneration(cfg, e)
			if err != nil {
				return err
			}
			a := e.Result.Allocation
			next.StateDir, err = dircustody.GenerationDirectory(cfg.StateDir, a.ID)
			if err != nil {
				return err
			}
			anchor, err := dircustody.GenerationDirectory(filepath.Dir(cfg.AnchorPath), a.ID)
			if err != nil {
				return err
			}
			next.AnchorPath = filepath.Join(anchor, filepath.Base(cfg.AnchorPath))
			_, anchorErr := os.Lstat(next.AnchorPath)
			fresh := errors.Is(anchorErr, os.ErrNotExist)
			if anchorErr != nil && !fresh {
				return anchorErr
			}
			ca, err := dirintake.GenerationMediationCA(anchor, a.Digest(), fresh)
			if err != nil {
				return err
			}
			next.Enrollment.MediationCASHA256 = ca.SHA256()
			if fresh {
				if _, err = dirintake.ProvisionBroker(ctx, next.StateDir, next.AnchorPath, next.AnchorBinding, next.Enrollment); err != nil {
					return err
				}
			}
			// The intake anchor is separately retained, only the original
			// broker state may supply a matching committed head.
			_, head, err := dirintake.PreflightBroker(ctx, next.StateDir, next.AnchorPath, next.AnchorBinding, writeranchor.Head{})
			if err != nil {
				return err
			}
			next.PinnedHead = head
			return serveWithCA(ctx, next, func(configuration) (*dirintake.MediationCA, error) { return ca, nil })
		})
	}
}

func resolveGeneration(cfg configuration, e dircustody.HostGenerationEvidence) (configuration, error) {
	if cfg.GenerationContinuity == nil || cfg.ContinuityAuthority == nil {
		return cfg, dirintake.ErrIntakeConflict
	}
	next := cfg
	a := e.Result.Allocation
	pin, err := cfg.GenerationContinuity.ForGeneration(e)
	if err != nil {
		return next, err
	}
	authority := *cfg.ContinuityAuthority
	authority.Pin = pin
	next.ContinuityAuthority = &authority
	next.Enrollment.Allocation = a
	next.Enrollment.Paths = e.Result.Paths
	next.Enrollment.InitialHead.CheckpointSHA256 = nativeidentity.Fingerprint([]byte("garm-fenced-intake-genesis/v1\x00" + cfg.Enrollment.InitialHead.CheckpointSHA256 + "\x00" + a.Digest()))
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

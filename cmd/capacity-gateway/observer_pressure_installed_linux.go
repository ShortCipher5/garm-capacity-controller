//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerpressureowner"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurehold"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type installedPressureRoster struct {
	epoch    uint64
	digest   string
	report   tier1writer.SiteAssignmentReport
	advisory *signedPressureAdvisory
}

func (r installedPressureRoster) matches(cohorts []observerPressureCohort) bool {
	if len(cohorts) != 1 || cohorts[0].host != r.report.Site.Host {
		return false
	}
	e, owner := cohorts[0].monitoring.Enrollment, r.report.Site.Owner
	// The connected-host registry revision and the native domain's ledger
	// sequence have different authorities. The manifest and reviewers bind
	// the former, and the canonical writer's signed roster binds the latter.
	// Join the two observations on the independently verified daemon route.
	return e.HostID == r.report.Site.Host && e.ConnectionRevision > 0 && owner.BindingRevision > 0 &&
		e.DaemonSPKISHA256 == owner.NativeKey && e.OriginSHA256 == owner.NativeOrigin &&
		e.ScopeSHA256 == owner.NativeRoute
}

func siteRosterDigest(report tier1writer.SiteAssignmentReport) (string, error) {
	if report.WriterGeneration == 0 || !observerPressurePin(report.Activation) ||
		!observerPressurePin(report.WriterLineage) || !observerPressureHostID.MatchString(report.Site.Host) ||
		len(report.Site.Assignments) == 0 || len(report.Site.Assignments) > 128 {
		return "", gatewayrpc.ErrConfiguration
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

type installedPressureControllerConfig struct {
	ObserverConfig      string                   `json:"observer_config"`
	HeldTimestampConfig string                   `json:"held_timestamp_config,omitempty"`
	EpochDirectory      string                   `json:"epoch_directory"`
	EpochDevice         uint64                   `json:"epoch_device"`
	EpochInode          uint64                   `json:"epoch_inode"`
	Writer              tier1writer.ClientConfig `json:"writer"`
	WriterTLS           securefiles.TLSFiles     `json:"writer_tls"`
}

func (c installedPressureControllerConfig) valid() bool {
	return filepath.IsAbs(c.ObserverConfig) && filepath.Clean(c.ObserverConfig) == c.ObserverConfig &&
		filepath.IsAbs(c.EpochDirectory) && c.EpochDevice != 0 && c.EpochInode != 0 &&
		c.Writer.ExpectedGeneration > 0 && observerPressurePin(c.Writer.ExpectedLineageID) &&
		observerPressurePin(c.Writer.ServerLeafFingerprint)
}

type installedPressureLaunch struct {
	ObserverConfig      string                           `json:"observer_config"`
	HeldTimestampConfig string                           `json:"held_timestamp_config,omitempty"`
	WriterClientSPKI    string                           `json:"writer_client_spki,omitempty"`
	Epoch               uint64                           `json:"epoch"`
	Envelope            string                           `json:"envelope_sha256"`
	Report              tier1writer.SiteAssignmentReport `json:"report"`
}

func runInstalledPressureController(ctx context.Context, path string) error {
	if os.Geteuid() != 0 || ctx.Err() != nil || !installedObserverNoNewPrivileges() {
		return gatewayrpc.ErrConfiguration
	}
	raw, err := securefiles.Read(path, 64<<10)
	if err != nil {
		return err
	}
	var cfg installedPressureControllerConfig
	if gatewayrpc.Decode(bytes.NewReader(raw), &cfg) != nil || !cfg.valid() {
		return gatewayrpc.ErrConfiguration
	}
	if err := installedObserverInputs(cfg.ObserverConfig); err != nil {
		return err
	}
	trust, err := readObserverPressureOperatorTrust()
	if err != nil {
		return err
	}
	writerTLS, err := securefiles.LoadTLS(cfg.WriterTLS)
	if err != nil {
		return err
	}
	writer, err := tier1writer.NewClient(cfg.Writer, writerTLS)
	if err != nil {
		return err
	}
	defer writer.Close()
	probe, cancel := context.WithTimeout(ctx, 30*time.Second)
	report, err := writer.ReadSiteAssignments(probe)
	cancel()
	if err != nil {
		return err
	}
	if report.Site.Epoch != trust.epoch ||
		report.Site.Guard != observerpressureowner.SiteDirectoryIdentity(cfg.EpochDevice, cfg.EpochInode) {
		return gatewayrpc.ErrConfiguration
	}
	digest, err := siteRosterDigest(report)
	if err != nil {
		return err
	}
	envelope := hex.EncodeToString(trust.envelopeSHA256[:])
	var writerClientSPKI string
	if cfg.HeldTimestampConfig != "" {
		if pin, ok := observerDashboardTLSLocalPin(writerTLS); ok {
			writerClientSPKI = hex.EncodeToString(pin[:])
		}
	}
	wire, err := json.Marshal(installedPressureLaunch{ObserverConfig: cfg.ObserverConfig, HeldTimestampConfig: cfg.HeldTimestampConfig,
		WriterClientSPKI: writerClientSPKI, Epoch: trust.epoch, Envelope: envelope, Report: report})
	if err != nil {
		return err
	}
	installation, err := observerpressureowner.OpenInstallation(cfg.EpochDirectory, cfg.EpochDevice, cfg.EpochInode,
		trust.epoch, digest, envelope, observerpressureowner.WriterPin{Lineage: cfg.Writer.ExpectedLineageID, ServerLeaf: cfg.Writer.ServerLeafFingerprint, Generation: cfg.Writer.ExpectedGeneration})
	if err != nil {
		return err
	}
	defer installation.Close()
	verify := installedPressureVerifier{writer.ReadSiteAssignments, readObserverPressureOperatorTrust, installation.ManagedOwnerPresent, trust, digest}
	generation, err := startInstalledPressure(ctx, verify, func() (*observerpressureowner.Generation, error) {
		return installation.Start(wire, "--tier3-pressure-child")
	})
	if err != nil {
		return err
	}
	runErr := monitorInstalledPressure(ctx, verify, generation.Exited(), installation.RenewProof)
	reap, stopReap := context.WithTimeout(context.Background(), 20*time.Second)
	defer stopReap()
	if err := installation.Reap(reap); err != nil {
		return err
	}
	return runErr
}

type installedPressureVerifier struct {
	read      func(context.Context) (tier1writer.SiteAssignmentReport, error)
	trustRead func() (observerPressureDeploymentTrust, error)
	ownerLive func() bool
	trust     observerPressureDeploymentTrust
	expected  string
}

func (v installedPressureVerifier) current(ctx context.Context) (observerpressureowner.ProofWindow, error) {
	if ctx.Err() != nil || !v.ownerLive() {
		return observerpressureowner.ProofWindow{}, errors.New("managed site owner withdrawn")
	}
	proof, err := observerpressureowner.CaptureProofWindow()
	if err != nil {
		return proof, err
	}
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	report, err := v.read(probe)
	digest, digestErr := siteRosterDigest(report)
	if err != nil || digestErr != nil || digest != v.expected || probe.Err() != nil || !v.ownerLive() {
		return observerpressureowner.ProofWindow{}, errors.New("managed site assignment authority unavailable or changed")
	}
	current, err := v.trustRead()
	if err != nil || current.epoch != v.trust.epoch || current.envelopeSHA256 != v.trust.envelopeSHA256 ||
		!bytes.Equal(current.publisher, v.trust.publisher) || probe.Err() != nil {
		return observerpressureowner.ProofWindow{}, errors.New("signed pressure authorization withdrawn")
	}
	return proof, nil
}

// The caller holds the collector epoch lock throughout verification, spawn,
// monitoring and reap. The initial pre-lock roster may propose identity only.
func startInstalledPressure(ctx context.Context, verify installedPressureVerifier, start func() (*observerpressureowner.Generation, error)) (*observerpressureowner.Generation, error) {
	if _, err := verify.current(ctx); err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return start()
}

func monitorInstalledPressure(ctx context.Context, verify installedPressureVerifier, exited <-chan struct{}, renew func(observerpressureowner.ProofWindow) error) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-exited:
			return errors.New("signed pressure collector exited")
		default:
		}
		// The first check is immediate. A child cannot publish until it has
		// received a short proof from this post-spawn canonical observation.
		proof, err := verify.current(ctx)
		if err != nil {
			return err
		}
		if err := renew(proof); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-exited:
			return errors.New("signed pressure collector exited")
		case <-ticker.C:
		}
	}
}

func runInstalledPressureChild(ctx context.Context) error {
	if !installedObserverProcess() || ctx.Err() != nil || observerpressureowner.VerifyInheritedSupervisor(5) != nil {
		return gatewayrpc.ErrConfiguration
	}
	raw, err := observerpressureowner.ReadLaunchInput(4)
	if err != nil {
		return err
	}
	var input installedPressureLaunch
	if gatewayrpc.Decode(bytes.NewReader(raw), &input) != nil {
		return gatewayrpc.ErrConfiguration
	}
	if err := installedObserverInputs(input.ObserverConfig); err != nil {
		return err
	}
	trust, err := readObserverPressureOperatorTrust()
	if err != nil || trust.epoch != input.Epoch || hex.EncodeToString(trust.envelopeSHA256[:]) != input.Envelope {
		return gatewayrpc.ErrConfiguration
	}
	authority, stop, err := observerpressureowner.WatchInheritedProof(ctx, 3, time.Now().Add(maxObserverPressureManifestAge))
	if err != nil {
		return err
	}
	defer stop()
	launch, err := prepareInstalledPressure(authority, input.ObserverConfig, input.Report, trust, input.HeldTimestampConfig, input.WriterClientSPKI)
	if err != nil {
		return err
	}
	if addon, ok := launch.base.pressure.addon.(*reviewedObserverPressureAddon); ok && addon.advisory != nil {
		defer addon.advisory.db.Close()
	}
	return servePreparedSignedObserverPressure(authority, launch, nil)
}

func prepareInstalledPressure(ctx context.Context, configPath string, report tier1writer.SiteAssignmentReport, trust observerPressureDeploymentTrust, heldTimestampConfig, writerClientSPKI string) (*preparedSignedObserverPressureLaunch, error) {
	config, err := readSignedObserverConfig(configPath)
	if err != nil {
		return nil, err
	}
	if report.Site.Epoch != trust.epoch || !observerPressurePin(report.Site.Guard) || !matchesManagedObserverScope(config.config, report) {
		return nil, gatewayrpc.ErrConfiguration
	}
	if err := installedObserverConfigFiles(config.config); err != nil {
		return nil, err
	}
	bundle, err := readInstalledPressureBundle(ctx, report, trust.epoch)
	if err != nil {
		return nil, err
	}
	input, err := loadObserverPressureDeploymentArtifactsWithRetention(bundle, config.digest, trust, securefiles.Read, time.Now)
	if err != nil {
		return nil, err
	}
	base, err := preflightSignedObserverPressureSnapshot(config, input)
	if err != nil {
		return nil, err
	}
	if err := verifyManagedObserverSource(ctx, config.config.Stock, report); err != nil {
		return nil, err
	}
	launch, err := prepareSignedObserverPressureStartupFromDormant(ctx, base)
	if err != nil {
		return nil, err
	}
	if heldTimestampConfig != "" && observerDashboardTLSPeerPin(writerClientSPKI) {
		// This optional consumer can decline independently of the observer.
		launch.timestamp = prepareInstalledObserverHeldTimestamp(ctx, heldTimestampConfig, config, launch, report, trust, input, writerClientSPKI)
	}
	if bundle.installed.advisory == nil {
		return launch, nil
	}
	addon, ok := base.pressure.addon.(*reviewedObserverPressureAddon)
	cohorts, _, err := bundle.reservations.preflightManifestByPolicy(input.manifest, bundle.digest, bundle.hosts, time.Now(), true)
	if !ok || err != nil || len(cohorts) != 1 {
		return nil, gatewayrpc.ErrConfiguration
	}
	identity := pressurehold.WindowIdentity{
		Host: report.Site.Host, BootID: cohorts[0].monitoring.Observer.BootID, BindingDigest: bundle.installed.digest,
		Authority: sha256.Sum256(trust.publisher), Epoch: trust.epoch,
	}
	lease, cancel := context.WithDeadline(ctx, base.pressure.expiry)
	if advice, err := openInstalledPressureAdvisory(lease, *bundle.installed.advisory, identity, report); err != nil {
		cancel()
		return nil, err
	} else {
		addon.advisory = advice
		context.AfterFunc(ctx, cancel)
	}
	return launch, nil
}

func verifyManagedObserverSource(ctx context.Context, stock observerStockConfig, report tier1writer.SiteAssignmentReport) error {
	tls, err := securefiles.LoadTLS(stock.ClientTLS)
	if err != nil {
		return err
	}
	managed, err := garmapi.NewManagedDemandWithServerName(stock.Endpoint, stock.ServerKeyPin, stock.Controller, stock.ServerName,
		tls, stock.Providers, stock.Repositories)
	if err != nil {
		return err
	}
	defer managed.Close()
	probe, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	view, err := managed.ObserveCollectorAssignments(probe)
	if err != nil || view.Source != report.Site.Source || view.Guard != report.Site.Guard || view.Epoch != report.Site.Epoch ||
		len(view.Pools) != len(report.Site.Assignments) {
		return gatewayrpc.ErrConfiguration
	}
	for i, pool := range view.Pools {
		row := report.Site.Assignments[i]
		if pool.Pool != row.Pool || pool.Provider != row.Provider || pool.OwnerKind != "repository" ||
			pool.Owner != row.Repository || pool.OwnershipFingerprint != row.PoolIdentity {
			return gatewayrpc.ErrConfiguration
		}
	}
	return nil
}

// The ordinary observer's source must select the same complete repo and
// provider scope as the authenticated canonical writer.
func matchesManagedObserverScope(config observerDashboardConfig, report tier1writer.SiteAssignmentReport) bool {
	var repos, providers []string
	for _, scope := range report.Site.Assignments {
		repos = append(repos, scope.Repository)
		providers = append(providers, scope.Provider)
	}
	r, p := slices.Clone(config.Stock.Repositories), slices.Clone(config.Stock.Providers)
	slices.Sort(r)
	slices.Sort(p)
	slices.Sort(repos)
	slices.Sort(providers)
	return slices.Equal(r, slices.Compact(repos)) && slices.Equal(p, slices.Compact(providers))
}

func readInstalledPressureBundle(ctx context.Context, report tier1writer.SiteAssignmentReport, epoch uint64) (*observerPressurePilotApprovalBundle, error) {
	digest, err := siteRosterDigest(report)
	if err != nil || !observerPressureAuthorityLive(ctx) {
		return nil, gatewayrpc.ErrConfiguration
	}
	raw, err := securefiles.Read(observerPressureDeploymentBundlePath, maxObserverPressureDeploymentBundleBytes)
	if err != nil {
		return nil, err
	}
	var wire observerPressureSignedBundleV2
	if gatewayrpc.Decode(bytes.NewReader(raw), &wire) != nil || wire.Version != 2 ||
		wire.SiteRosterSHA256 != digest || len(wire.Hosts) != 1 || wire.Hosts[0] != report.Site.Host ||
		len(wire.Claims) > maxObserverPressureReserved || len(wire.SSH) != 1 || len(wire.Reviewers) != 2 {
		return nil, gatewayrpc.ErrConfiguration
	}
	files := []string{wire.Metadata.Path, wire.SSH[0].File.Path}
	for _, role := range wire.Reviewers {
		files = append(files, role.CA.Path, role.Certificate.Path, role.Key.Path)
	}
	for _, file := range files {
		if err := installedObserverFile(file, observerpressureowner.CollectorUID, 0600); err != nil {
			return nil, err
		}
	}
	// These role descriptions still have to match their independently signed
	// envelope and the live TLS/SSH material loaded by the startup composer.
	var topology observerPressureReservationTopology
	topology.dashboardComplete, topology.inventoryComplete, topology.stockComplete = true, true, true
	var evidence []observerPressureReservationEvidence
	for _, claim := range wire.Claims {
		switch claim.Role {
		case pressureReservedStockIncusDaemon:
			if claim.Host != report.Site.Host || claim.Pin != report.Site.Owner.NativeKey {
				return nil, gatewayrpc.ErrConfiguration
			}
		case pressureReservedStockIncusClient:
			// The enrolled capsule exposes only its private Unix endpoint.
			return nil, gatewayrpc.ErrConfiguration
		}
		slot := observerPressureReservationSlot{claim.ID, claim.Role, claim.Host, claim.Connection}
		topology.configured = append(topology.configured, observerPressureReservationConfigured{slot, claim.Alias, claim.Pin})
		evidence = append(evidence, observerPressureReservationEvidence{slot, claim.Alias, claim.Pin})
	}
	reservations, err := assembleObserverPressureReservations(topology, evidence)
	if err != nil || !slices.Equal(wire.ReservedPins, reservations.pins) || !slices.Equal(wire.ReservedAliases, reservations.aliases) {
		return nil, gatewayrpc.ErrConfiguration
	}
	bundle := &observerPressurePilotApprovalBundle{authority: ctx, digest: wire.ManifestSHA256, hosts: wire.Hosts, reservations: reservations,
		installed: &installedPressureRoster{epoch, digest, report, wire.Advisory}}
	key := wire.SSH[0]
	bundle.files.reviewerMetadata = wire.Metadata.Path
	bundle.files.sshKeys = map[string]string{key.Alias: key.File.Path}
	bundle.fileApproval.reviewerMetadata = wire.Metadata.SHA256
	bundle.fileApproval.sshKeys = map[string][32]byte{key.Alias: key.File.SHA256}
	bundle.fileApproval.reviewers = make(map[observerPressureReviewerTLSIdentity]observerPressurePilotTLSDigests)
	for _, row := range wire.Reviewers {
		role := enrolledmonitoring.ReviewRole(row.Role)
		configured := observerPressurePilotReviewerFiles{host: row.Host, role: role,
			tls: securefiles.TLSFiles{CA: row.CA.Path, Certificate: row.Certificate.Path, Key: row.Key.Path}}
		bundle.files.reviewers = append(bundle.files.reviewers, configured)
		bundle.fileApproval.reviewers[observerPressureReviewerTLSIdentity{row.Host, role}] = observerPressurePilotTLSDigests{row.CA.SHA256, row.Certificate.SHA256, row.Key.SHA256}
	}
	return bundle, nil
}

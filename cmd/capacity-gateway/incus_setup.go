package main

import (
	"context"
	"encoding/hex"
	"path/filepath"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"golang.org/x/crypto/ssh"
)

type incusSetupConfiguration struct {
	TokenFile   string                     `json:"token_file"`
	Credentials map[string]string          `json:"admin_credential_files"`
	Targets     map[string]incusSetupEntry `json:"targets"`
}

type incusSetupBootstrap struct {
	Project               string `json:"project"`
	Listen                string `json:"private_listen_address"`
	ClientCertificateFile string `json:"client_certificate_file"`
}

// This optional pin belongs to the deployment configuration, not the
// document or an API request. Add Server never produces/verifies OpenPGP here.
type incusSetupBridgeEvidence struct {
	DocumentFile   string `json:"document_file"`
	DocumentSHA256 string `json:"document_sha256"`
	ArchiveFile    string `json:"archive_file,omitempty"`
}

type incusSetupEntry struct {
	// Legacy opt-in is accepted for compatibility but inert. Startup must
	// not mount the diagnostic until a real independent installed
	// commissioning source and restricted helper principal are available.
	PreparedConfiguredDiagnostics bool `json:"prepared_configured_diagnostics,omitempty"`

	// Optional, strictly separate commissioned fixed-helper diagnostic profile
	// (distinct from pristine v1 and from the inert legacy flag above).
	PreparedConfiguredCommissioning *incusSetupPreparedCommissioningConfig `json:"prepared_configured_commissioning,omitempty"`

	// Optional, default-off commissioned monitor onboarding/adoption binding
	// using the existing observer TLS listener's timestamp-only role and the
	// fixed restricted monitor inventory probe.
	MonitorCommissioning *incusSetupMonitorConfig     `json:"monitor_commissioning,omitempty"`
	MonitorInventory     *setupMonitorInventoryConfig `json:"monitor_inventory,omitempty"`

	// This optional independently pinned file selects only the no-package
	// initialization of a positively attested prepared clean baseline.
	CleanBaseline *incusSetupCleanBaselineSource `json:"clean_baseline,omitempty"`

	// Optional operator-owned diagnosis target, not a disk or driver change.
	StoragePreflightDriver string                         `json:"storage_preflight_driver,omitempty"`
	StorageIntent          *incussetup.Tier2StorageIntent `json:"storage_intent,omitempty"`
	ZFSWitness             *tier2ZFSWitnessConfig         `json:"zfs_witness,omitempty"`
	ZFSProbeReceiptFile    string                         `json:"zfs_probe_receipt_file,omitempty"`
	ZFSProbeReceiptSHA256  string                         `json:"zfs_probe_receipt_sha256,omitempty"`
	BridgeApplyConfigFile  string                         `json:"bridge_apply_configuration_file,omitempty"`
	BridgeEvidence         *incusSetupBridgeEvidence      `json:"bridge_evidence,omitempty"`
	Bootstrap              *incusSetupBootstrap           `json:"connector_bootstrap,omitempty"`
	Target                 incussetup.Target              `json:"target"`
	Profile                string                         `json:"onboarding_profile,omitempty"`
	Alias                  string                         `json:"admin_credential_alias"`
}

func loadIncusSetup(a *adminConfiguration) (map[string]adminview.IncusSetupTarget, string, error) {
	return loadIncusSetupWithStore(a, nil)
}
func loadIncusSetupWithStore(a *adminConfiguration, store *admission.SQLiteStore) (map[string]adminview.IncusSetupTarget, string, error) {
	c := a.IncusSetup
	if c == nil || len(c.Targets) < 1 || len(c.Targets) > 8 {
		return nil, "", adminview.ErrConfiguration
	}
	token, resolve, forbidden, e := nativePreparationAccess(a, &nativePreparationConfiguration{TokenFile: c.TokenFile, Credentials: c.Credentials})
	if e != nil || !validNativeRegistrationToken(token) {
		return nil, "", adminview.ErrConfiguration
	}
	var roleFiles []string
	if a.Rotation != nil {
		roleFiles = append(roleFiles, a.Rotation.TokenFile)
	}
	if a.NativePreparation != nil {
		roleFiles = append(roleFiles, a.NativePreparation.TokenFile)
	}
	if a.NativePlanning != nil {
		roleFiles = append(roleFiles, a.NativePlanning.TokenFile)
	}
	if a.NativeAssets != nil {
		roleFiles = append(roleFiles, a.NativeAssets.TokenFile)
	}
	if a.NativeRegistration != nil {
		roleFiles = append(roleFiles, a.NativeRegistration.PlanningTokenFile, a.NativeRegistration.PreparationTokenFile)
	}
	for _, p := range roleFiles {
		if p == "" {
			continue
		}
		raw, e := securefiles.Read(p, 256)
		if e != nil || strings.TrimSpace(string(raw)) == token {
			return nil, "", adminview.ErrConfiguration
		}
	}
	out := map[string]adminview.IncusSetupTarget{}
	seen := map[string]bool{}
	for id, entry := range c.Targets {
		t := entry.Target
		switch entry.StoragePreflightDriver {
		case "", "dir", "zfs":
		default:
			return nil, "", adminview.ErrConfiguration
		}
		if b := entry.Bootstrap; b != nil {
			raw, err := securefiles.Read(b.ClientCertificateFile, 16384)
			if err != nil {
				return nil, "", err
			}
			t.Bootstrap, err = incussetup.NewConnectorBootstrap(b.Project, b.Listen, raw)
			if err != nil {
				return nil, "", err
			}
			if entry.Profile != "" {
				if a.IncusOnboarding == nil {
					return nil, "", adminview.ErrConfiguration
				}
				p, ok := a.IncusOnboarding.Profiles[entry.Profile]
				if !ok || p.Project != b.Project || p.Endpoint != "https://"+b.Listen || p.TLS.Certificate != b.ClientCertificateFile {
					return nil, "", adminview.ErrConfiguration
				}
			}
		}
		if !admission.ValidOnboardingProfileID(id) || !admission.ValidOnboardingProfileID(entry.Alias) || !t.Valid() {
			return nil, "", adminview.ErrConfiguration
		}
		host, err := hostbootstrap.PublicKey(t.HostKey)
		if err != nil {
			return nil, "", adminview.ErrConfiguration
		}
		hostFP := ssh.FingerprintSHA256(host)
		k, e := resolve(context.Background(), entry.Alias)
		if e != nil || k == nil || forbidden[t.AdminFingerprint] || ssh.FingerprintSHA256(k.PublicKey()) != t.AdminFingerprint || seen[hostFP] {
			return nil, "", adminview.ErrConfiguration
		}
		seen[hostFP] = true
		var enroll func(context.Context, string, incussetup.Report) error
		var anchor *setupAnchorSource
		var verify func(context.Context, string, string) bool
		if entry.Profile != "" {
			if a.IncusOnboarding == nil {
				return nil, "", adminview.ErrConfiguration
			}
			profile, ok := a.IncusOnboarding.Profiles[entry.Profile]
			if !ok || (profile.ServerKeySHA256 == "" && profile.TrustFromSetup == "") || profile.Project == "" {
				return nil, "", adminview.ErrConfiguration
			}
			if profile.TrustFromSetup != "" {
				if profile.TrustFromSetup != id {
					return nil, "", adminview.ErrConfiguration
				}
				src, e := setupProfileAnchor(a, entry.Profile, profile, store)
				if e != nil {
					return nil, "", e
				}
				anchor = src
				enroll = src.enroll
				verify = func(ctx context.Context, cert, version string) bool {
					ident, e := src.PhysicalIdentity(ctx)
					return e == nil && ident.Valid() && ident.CertificateFingerprint() == cert && ident.ServerVersion() == version
				}
			} else {
				checked, e := onboardingProfileClient(profile)
				if e != nil {
					return nil, "", e
				}
				checked.Close()
				verify = func(ctx context.Context, cert, version string) bool {
					client, e := onboardingProfileClient(profile)
					if e != nil {
						return false
					}
					defer client.Close()
					ident, e := client.PhysicalIdentity(ctx)
					return e == nil && ident.Valid() && cert != "" && ident.CertificateFingerprint() == cert && ident.ServerVersion() == version
				}
			}
		}
		clean := entry.CleanBaseline
		stillAuthorized := func(ctx context.Context) bool { return clean != nil && clean.authorized(ctx, id, t) }
		if clean != nil {
			// A separate commissioner must issue the prepared image/host
			// binding. Do not combine it with package apply or infer ZFS
			// support from the existing stock-dir connector.
			if entry.StoragePreflightDriver == "zfs" || entry.ZFSProbeReceiptFile != "" || entry.ZFSProbeReceiptSHA256 != "" ||
				entry.BridgeApplyConfigFile != "" || entry.BridgeEvidence != nil || t.Bootstrap == nil || anchor == nil {
				return nil, "", adminview.ErrConfiguration
			}
			// Receipt absence, expiry or withdrawal disables only this lane.
			// Other configured servers must remain available across restarts.
			if !clean.configuredFor(id) {
				return nil, "", adminview.ErrConfiguration
			}
			enroll = func(ctx context.Context, digest string, report incussetup.Report) error {
				baseline, err := clean.loadFor(time.Now(), id, t)
				if err != nil {
					return err
				}
				scope, cancel := context.WithDeadline(ctx, baseline.ExpiresAt)
				defer cancel()
				return anchor.enrollGuarded(scope, digest, report, stillAuthorized)
			}
		}
		configured := adminview.IncusSetupTarget{Target: t, Profile: entry.Profile, StoragePreflightDriver: entry.StoragePreflightDriver, VerifyRoute: verify, EnrollFresh: enroll, Execute: func(ctx context.Context, prev *incussetup.Report) (incussetup.Report, error) {
			k, err := resolve(ctx, entry.Alias)
			if err != nil {
				return incussetup.Report{}, err
			}
			if clean != nil {
				baseline, err := clean.loadFor(time.Now(), id, t)
				if err != nil {
					return incussetup.Report{}, err
				}
				scope, cancel := context.WithDeadline(ctx, baseline.ExpiresAt)
				defer cancel()
				var report incussetup.Report
				if prev != nil {
					report, err = t.RunCleanReviewedSetup(scope, k, baseline, prev, t.CleanReview(baseline, *prev), stillAuthorized)
				} else {
					report, err = t.RunCleanGuarded(scope, k, baseline, nil, stillAuthorized)
				}
				if err != nil {
					return incussetup.Report{}, err
				}
				if !stillAuthorized(scope) {
					return incussetup.Report{}, adminview.ErrConfiguration
				}
				return report, nil
			}
			return t.Run(ctx, k, prev)
		}}
		if clean != nil {
			configured.RecoverCompletedSetup = func(ctx context.Context, digest string) error {
				baseline, err := clean.loadFor(time.Now(), id, t)
				if err != nil {
					return err
				}
				key, err := resolve(ctx, entry.Alias)
				if err != nil {
					return err
				}
				report, err := t.RunCleanReviewedSetup(ctx, key, baseline, nil, digest, stillAuthorized)
				if err != nil {
					return err
				}
				return enroll(ctx, digest, report)
			}
			configured.CleanBaselineReview = func(report incussetup.Report) string {
				baseline, err := clean.loadFor(time.Now(), id, t)
				if err != nil {
					return ""
				}
				return t.CleanReview(baseline, report)
			}
		}
		if entry.PreparedConfiguredCommissioning != nil {
			cfg := *entry.PreparedConfiguredCommissioning
			if clean == nil || anchor == nil || entry.Profile == "" ||
				!admission.ValidOnboardingProfileID(cfg.RestrictedCredentialAlias) ||
				cfg.RestrictedCredentialAlias == entry.Alias {
				return nil, "", adminview.ErrConfiguration
			}
			restrictedKey, err := resolve(context.Background(), cfg.RestrictedCredentialAlias)
			if err != nil || restrictedKey == nil || restrictedKey.PublicKey().Type() != ssh.KeyAlgoED25519 {
				return nil, "", adminview.ErrConfiguration
			}
			restrictedFP := ssh.FingerprintSHA256(restrictedKey.PublicKey())
			if forbidden[restrictedFP] || restrictedFP == t.AdminFingerprint || restrictedFP == hostFP {
				return nil, "", adminview.ErrConfiguration
			}
			observer, err := newCommissionedPreparedConfiguredObserver(id, entry.Profile, t, clean, anchor, cfg, func(ctx context.Context) (ssh.Signer, error) {
				return resolve(ctx, cfg.RestrictedCredentialAlias)
			})
			if err != nil {
				return nil, "", err
			}
			configured.ObservePreparedConfigured = observer.observe
		}
		if entry.MonitorCommissioning != nil {
			mcfg := *entry.MonitorCommissioning
			if (!mcfg.AllowExistingHost && clean == nil) || anchor == nil || store == nil || entry.Profile == "" || a.IncusOnboarding == nil ||
				len(a.IncusOnboarding.Targets) == 0 ||
				!admission.ValidOnboardingProfileID(mcfg.ProbeCredentialAlias) ||
				mcfg.ProbeCredentialAlias == entry.Alias ||
				(entry.PreparedConfiguredCommissioning != nil && mcfg.ProbeCredentialAlias == entry.PreparedConfiguredCommissioning.RestrictedCredentialAlias) {
				return nil, "", adminview.ErrConfiguration
			}
			var cleanSource incusSetupCleanBaselineSource
			if clean != nil {
				cleanSource = *clean
			}
			probeKey, err := resolve(context.Background(), mcfg.ProbeCredentialAlias)
			if err != nil || probeKey == nil || probeKey.PublicKey().Type() != ssh.KeyAlgoED25519 {
				return nil, "", adminview.ErrConfiguration
			}
			probeFP := ssh.FingerprintSHA256(probeKey.PublicKey())
			if forbidden[probeFP] || probeFP == t.AdminFingerprint || probeFP == hostFP {
				return nil, "", adminview.ErrConfiguration
			}
			monObserver, err := newIncusSetupMonitorObserver(mcfg, cleanSource, id, entry.Profile, t, anchor, store, a.IncusOnboarding.Targets, probeKey, func(ctx context.Context) (ssh.Signer, error) {
				return resolve(ctx, mcfg.ProbeCredentialAlias)
			})
			if err != nil {
				return nil, "", err
			}
			configured.ObserveMonitor = monObserver.observe
		}
		if entry.MonitorInventory != nil {
			cfg := *entry.MonitorInventory
			if configured.ObserveMonitor != nil || cfg.ProbeCredentialAlias == entry.Alias ||
				(entry.PreparedConfiguredCommissioning != nil && cfg.ProbeCredentialAlias == entry.PreparedConfiguredCommissioning.RestrictedCredentialAlias) {
				return nil, "", adminview.ErrConfiguration
			}
			key, err := resolve(context.Background(), cfg.ProbeCredentialAlias)
			if err != nil || key == nil || forbidden[ssh.FingerprintSHA256(key.PublicKey())] {
				return nil, "", adminview.ErrConfiguration
			}
			configured.ObserveMonitor, err = cfg.monitorObserver(id, t, key, func(ctx context.Context) (ssh.Signer, error) {
				return resolve(ctx, cfg.ProbeCredentialAlias)
			})
			if err != nil {
				return nil, "", err
			}
		}
		zfsSource, e := newTier2ZFSReceiptSource(entry, id, t)
		if e != nil {
			return nil, "", e
		}
		if zfsSource != nil {
			configured.InspectStorage = zfsSource.inspect(configured.Execute, func(ctx context.Context, policy incussetup.Tier2StorageProbePolicy, stillAuthorized func(context.Context) bool) (incussetup.Report, incussetup.Tier2StorageProbeEvidence, error) {
				k, err := resolve(ctx, entry.Alias)
				if err != nil {
					return incussetup.Report{}, incussetup.Tier2StorageProbeEvidence{}, err
				}
				report, _, evidence, err := t.InspectTier2StorageWithSSHProbeGuarded(ctx, k, id, incussetup.Tier2StorageIntent{Driver: "zfs"}, policy, stillAuthorized)
				return report, evidence, err
			})
		}
		zfsWitness, zfsIntent, e := newTier2ZFSWitness(entry)
		if e != nil {
			return nil, "", e
		}
		if zfsWitness != nil {
			configured.InspectStoragePlan = func(ctx context.Context) (incussetup.Report, incussetup.Tier2StoragePlan, error) {
				k, err := resolve(ctx, entry.Alias)
				if err != nil {
					return incussetup.Report{}, incussetup.Tier2StoragePlan{}, err
				}
				return t.InspectTier2Storage(ctx, k, id, zfsIntent, zfsWitness)
			}
		}
		input, hasInput := loadIncusSetupBridgeEvidence(entry.BridgeEvidence, time.Now())
		archive := ""
		if hasInput {
			archive = entry.BridgeEvidence.ArchiveFile
		}
		if entry.BridgeApplyConfigFile != "" {
			if entry.BridgeEvidence != nil {
				return nil, "", adminview.ErrConfiguration
			}
			backend, err := loadTier2BridgeBackend(entry.BridgeApplyConfigFile)
			if err != nil || backend == nil || backend.TargetID() != id || !backend.MatchesTarget(t) {
				return nil, "", adminview.ErrConfiguration
			}
			configured.Bridge = backend
			input, hasInput = backend.ReviewInput(), true
		}
		if hasInput {
			configured.Inspect = func(ctx context.Context) (incussetup.Report, incussetup.BridgeDependencyReview, error) {
				k, err := resolve(ctx, entry.Alias)
				if err != nil {
					return incussetup.Report{}, incussetup.BridgeDependencyReview{}, err
				}
				report, review, err := t.InspectWithBridgeDependencyReview(ctx, k, id, input)
				if err == nil && archive != "" {
					review = review.VerifyLocalArchive(ctx, archive)
				}
				return report, review, err
			}
			if zfsWitness != nil {
				configured.InspectStoragePlan = nil
				configured.ObserveStoragePlan = func(ctx context.Context, report incussetup.Report) (incussetup.Tier2StoragePlan, error) {
					return t.ObserveTier2StorageFromInspection(ctx, id, zfsIntent, report, zfsWitness)
				}
			}
			if zfsSource != nil {
				configured.InspectStorage = nil
				configured.ObserveStorage = func(ctx context.Context, report incussetup.Report) incussetup.Tier2StorageProbeEvidence {
					return zfsSource.observe(ctx, func(scope context.Context, policy incussetup.Tier2StorageProbePolicy, guard func(context.Context) bool) incussetup.Tier2StorageProbeEvidence {
						key, err := resolve(scope, entry.Alias)
						if err != nil {
							return incussetup.Tier2StorageProbeEvidence{}
						}
						return t.ObserveTier2PassiveStorage(scope, key, id, report, policy, guard)
					})
				}
			}
		}
		out[id] = configured
	}
	return out, token, nil
}

// Absent or unqualified evidence keeps the ordinary diagnosis available.
// It cannot grant an install and is never re-read in response to HTTP input.
func loadIncusSetupBridgeEvidence(e *incusSetupBridgeEvidence, now time.Time) (incussetup.VerifiedBridgeDependencyInput, bool) {
	var none incussetup.VerifiedBridgeDependencyInput
	if e == nil || len(e.DocumentFile) > 4096 || !filepath.IsAbs(e.DocumentFile) || filepath.Clean(e.DocumentFile) != e.DocumentFile ||
		len(e.DocumentSHA256) != 64 || e.DocumentSHA256 != strings.ToLower(e.DocumentSHA256) {
		return none, false
	}
	if _, err := hex.DecodeString(e.DocumentSHA256); err != nil {
		return none, false
	}
	raw, err := securefiles.Read(e.DocumentFile, 16<<10)
	if err != nil {
		return none, false
	}
	input, err := incussetup.DecodeVerifiedBridgeDependencyInput(raw, e.DocumentSHA256, now)
	return input, err == nil
}

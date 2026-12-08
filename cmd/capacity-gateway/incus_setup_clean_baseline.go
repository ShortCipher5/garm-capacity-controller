package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"golang.org/x/crypto/ssh"
)

// This file and its exact hash are deployment-owned. The UI only selects a
// configured target; it cannot supply a profile, receipt, or any of its pins.
type incusSetupCleanBaselineSource struct {
	File            string `json:"file"`
	SHA256          string `json:"sha256"`
	HostReceiptFile string `json:"host_receipt_file"`
}

func (s incusSetupCleanBaselineSource) load(now time.Time) (incussetup.CleanBaseline, error) {
	var none incussetup.CleanBaseline
	if len(s.File) > 4096 || !filepath.IsAbs(s.File) || filepath.Clean(s.File) != s.File ||
		len(s.SHA256) != sha256.Size*2 || strings.ToLower(s.SHA256) != s.SHA256 {
		return none, adminview.ErrConfiguration
	}
	raw, err := securefiles.Read(s.File, 8192)
	if err != nil {
		return none, adminview.ErrConfiguration
	}
	h := sha256.Sum256(raw)
	if hex.EncodeToString(h[:]) != s.SHA256 {
		return none, adminview.ErrConfiguration
	}
	var baseline incussetup.CleanBaseline
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil || json.Unmarshal(raw, &baseline) != nil || !baseline.Valid(now) {
		return none, adminview.ErrConfiguration
	}
	// Explicit canonical fields and order reject duplicates, extra fields,
	// alternate encodings, and case-insensitive aliases.
	canonical, err := json.Marshal(baseline)
	if err != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return none, adminview.ErrConfiguration
	}
	return baseline, nil
}

var cleanIssuanceID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
var cleanIssuanceSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s incusSetupCleanBaselineSource) configuredFor(targetID string) bool {
	return len(s.File) <= 4096 && filepath.IsAbs(s.File) && filepath.Clean(s.File) == s.File &&
		len(s.HostReceiptFile) <= 4096 && filepath.IsAbs(s.HostReceiptFile) &&
		filepath.Clean(s.HostReceiptFile) == s.HostReceiptFile && s.HostReceiptFile != s.File &&
		cleanIssuanceSHA.MatchString(s.SHA256) && s.SHA256 != strings.Repeat("0", 64) &&
		cleanIssuanceID.MatchString(targetID)
}

// The same exact issuance bytes must be pinned by the baseline, protected
// on the controller, and checked by hash at the fixed on-host path.
func (s incusSetupCleanBaselineSource) loadFor(now time.Time, targetID string, target incussetup.Target) (incussetup.CleanBaseline, error) {
	var none incussetup.CleanBaseline
	if !s.configuredFor(targetID) {
		return none, adminview.ErrConfiguration
	}
	b, err := s.load(now)
	if err != nil {
		return none, adminview.ErrConfiguration
	}
	raw, err := securefiles.Read(s.HostReceiptFile, 8192)
	if err != nil {
		return none, adminview.ErrConfiguration
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != b.HostProvisionSHA256 {
		return none, adminview.ErrConfiguration
	}
	key, err := hostbootstrap.PublicKey(target.HostKey)
	if err != nil || key.Type() != ssh.KeyAlgoED25519 {
		return none, adminview.ErrConfiguration
	}
	expected := map[string]string{
		"schema": "garm-tier2-clean-instance-issuance/v1", "target_id": targetID,
		"ssh_host_key":   strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n"),
		"profile_sha256": b.ProfileSHA256, "image_sha256": b.ImageSHA256,
		"inspection_sha256": b.InspectionSHA256, "recipe_sha256": b.RecipeSHA256,
		"machine_id_sha256": b.MachineIDSHA256, "boot_id": b.BootID,
		"incus_version": b.IncusPackageVersion, "dnsmasq_base_version": b.DNSMasqPackageVersion,
		"issued_at": b.IssuedAt.UTC().Format(time.RFC3339), "expires_at": b.ExpiresAt.UTC().Format(time.RFC3339),
	}
	var receipt map[string]string
	if json.Unmarshal(raw, &receipt) != nil || len(receipt) != len(expected)+3 ||
		!cleanIssuanceID.MatchString(receipt["instance_id"]) {
		return none, adminview.ErrConfiguration
	}
	for field, value := range expected {
		if receipt[field] != value {
			return none, adminview.ErrConfiguration
		}
	}
	a, l := receipt["artifact_receipt_sha256"], receipt["launch_review_sha256"]
	if !cleanIssuanceSHA.MatchString(a) || !cleanIssuanceSHA.MatchString(l) ||
		a == l || a == strings.Repeat("0", 64) || l == strings.Repeat("0", 64) ||
		b.IssuedAt.Nanosecond() != 0 || b.ExpiresAt.Nanosecond() != 0 {
		return none, adminview.ErrConfiguration
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(append(canonical, '\n'), raw) {
		return none, adminview.ErrConfiguration
	}
	return b, nil
}

// A passing check is authority at this cutoff, not a cancellation receipt
// for any remote effect already dispatched. Uncertain outcomes stay held.
func (s incusSetupCleanBaselineSource) authorized(ctx context.Context, targetID string, target incussetup.Target) bool {
	if ctx.Err() != nil {
		return false
	}
	_, err := s.loadFor(time.Now(), targetID, target)
	return err == nil && ctx.Err() == nil
}

type cleanBaselineEnrollBinding struct {
	targetID string
	endpoint string
	project  string
	target   incussetup.Target
	clean    incusSetupCleanBaselineSource
	anchor   *setupAnchorSource
}

// buildCleanBaselineEnrollmentGuard binds Add Server host enrollment to the
// same current clean-baseline receipt, verified setup journal, and retained
// setup anchor so a stale review or withdrawn/expired receipt cannot mint a
// fresh host enrollment.
func buildCleanBaselineEnrollmentGuard(a *adminConfiguration, store *admission.SQLiteStore) func(context.Context, admission.DiscoveryReview) error {
	if a == nil || !a.EnableIncusSetup || a.IncusSetup == nil || a.IncusOnboarding == nil || store == nil {
		return nil
	}
	byProfile := map[string]cleanBaselineEnrollBinding{}
	byEndpointProject := map[string]cleanBaselineEnrollBinding{}
	for id, entry := range a.IncusSetup.Targets {
		if entry.CleanBaseline == nil || entry.Profile == "" || entry.Bootstrap == nil {
			continue
		}
		profile, ok := a.IncusOnboarding.Profiles[entry.Profile]
		if !ok || profile.TrustFromSetup != id {
			continue
		}
		anchor, err := setupProfileAnchor(a, entry.Profile, profile, store)
		if err != nil {
			continue
		}
		binding := cleanBaselineEnrollBinding{
			targetID: id,
			endpoint: profile.Endpoint,
			project:  profile.Project,
			target:   entry.Target,
			clean:    *entry.CleanBaseline,
			anchor:   anchor,
		}
		byProfile[entry.Profile] = binding
		byEndpointProject[profile.Endpoint+"\x00"+profile.Project] = binding
	}
	if len(byProfile) == 0 {
		return nil
	}
	return func(ctx context.Context, review admission.DiscoveryReview) error {
		if ctx == nil || ctx.Err() != nil {
			return admission.ErrConflict
		}
		binding, matched := byProfile[review.Profile]
		conn, connErr := store.Connection(ctx, review.Profile)
		if !matched && connErr == nil {
			binding, matched = byEndpointProject[conn.Endpoint+"\x00"+conn.Project]
		}
		if !matched {
			return nil
		}
		before, err := binding.clean.loadFor(time.Now(), binding.targetID, binding.target)
		if err != nil {
			return admission.ErrConflict
		}
		attempt, held, err := store.IncusSetupStatus(ctx, binding.targetID)
		if err != nil || held || !preparedVerifiedAttempt(binding.targetID, attempt) {
			return admission.ErrConflict
		}
		der, err := store.IncusSetupAnchor(ctx, binding.anchor.id, binding.anchor.binding)
		if err != nil || len(der) == 0 || len(der) > 8192 {
			return admission.ErrConflict
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
			return admission.ErrConflict
		}
		anchorSPKI := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		anchorSPKIHex := hex.EncodeToString(anchorSPKI[:])
		if connErr == nil {
			if conn.State != "approved" || conn.Endpoint != binding.endpoint || conn.Project != binding.project ||
				conn.ServerKeySHA256 != anchorSPKIHex {
				return admission.ErrConflict
			}
		}
		after, err := binding.clean.loadFor(time.Now(), binding.targetID, binding.target)
		if err != nil || after != before || ctx.Err() != nil {
			return admission.ErrConflict
		}
		return nil
	}
}

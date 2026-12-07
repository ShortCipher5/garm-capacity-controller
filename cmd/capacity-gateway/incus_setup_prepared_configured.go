package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"golang.org/x/crypto/ssh"
)

// preparedConfiguredScope is existing authority sampled for display. It
// grants neither enrollment nor permission to call the setup/apply path.
type preparedConfiguredScope struct {
	baseline incussetup.CleanBaseline
	attempt  admission.IncusSetupAttempt
	der      []byte
}
type preparedConfiguredPhysical struct {
	leaf, version, key, origin, scope, server string
}
type preparedConfiguredObserver struct {
	id       string
	listen   string
	current  func(context.Context) (preparedConfiguredScope, error)
	physical func(context.Context, []byte) (preparedConfiguredPhysical, error)
	witness  func(context.Context, incussetup.CleanBaseline, incussetup.PreparedConfiguredPin, func(context.Context) bool) (incussetup.PreparedConfiguredFacts, error)
}

func newPreparedConfiguredObserver(id string, target incussetup.Target, clean *incusSetupCleanBaselineSource, anchor *setupAnchorSource,
	signer func(context.Context) (ssh.Signer, error),
) *preparedConfiguredObserver {
	if clean == nil || !clean.configuredFor(id) || anchor == nil || anchor.id != id || anchor.store == nil ||
		target.Bootstrap == nil || !target.Valid() || anchor.profile.TrustFromSetup != id ||
		anchor.profile.Endpoint != "https://"+target.Bootstrap.Listen || anchor.profile.Project != target.Bootstrap.Project || signer == nil {
		return nil
	}
	// Configuration and pins are exact protected server-side inputs; capture
	// a private copy of the pointer-valued configuration before using them.
	bootstrap, baselineSource := *target.Bootstrap, *clean
	target.Bootstrap = &bootstrap
	return &preparedConfiguredObserver{
		id: id, listen: bootstrap.Listen,
		current: func(ctx context.Context) (preparedConfiguredScope, error) {
			if ctx == nil || ctx.Err() != nil {
				return preparedConfiguredScope{}, adminview.ErrConfiguration
			}
			attempt, held, err := anchor.store.IncusSetupStatus(ctx, id)
			if err != nil || held || !preparedVerifiedAttempt(id, attempt) {
				return preparedConfiguredScope{}, adminview.ErrConfiguration
			}
			baseline, err := baselineSource.loadFor(time.Now(), id, target)
			if err != nil {
				return preparedConfiguredScope{}, adminview.ErrConfiguration
			}
			der, err := anchor.store.IncusSetupAnchor(ctx, id, anchor.binding)
			if err != nil || len(der) == 0 || len(der) > 8192 {
				return preparedConfiguredScope{}, adminview.ErrConfiguration
			}
			// Status and the immutable anchor are separate read APIs. Bracket
			// the anchor and receipt, then compare the full scope again before
			// dispatch, after SSH authentication and after the observation.
			check, held, err := anchor.store.IncusSetupStatus(ctx, id)
			if err != nil || held || check != attempt || ctx.Err() != nil {
				return preparedConfiguredScope{}, adminview.ErrConfiguration
			}
			return preparedConfiguredScope{baseline, attempt, der}, nil
		},
		physical: func(ctx context.Context, der []byte) (preparedConfiguredPhysical, error) {
			client, err := anchor.client(der)
			if err != nil {
				return preparedConfiguredPhysical{}, err
			}
			defer client.Close()
			identity, err := client.PhysicalIdentity(ctx)
			if err != nil || !identity.Valid() {
				return preparedConfiguredPhysical{}, adminview.ErrConfiguration
			}
			return preparedConfiguredPhysical{
				identity.CertificateFingerprint(), identity.ServerVersion(), identity.ServerKeyFingerprint(),
				identity.OriginFingerprint(), identity.ScopeFingerprint(), identity.ServerName(),
			}, nil
		},
		witness: func(ctx context.Context, baseline incussetup.CleanBaseline, pin incussetup.PreparedConfiguredPin, stillAuthorized func(context.Context) bool) (incussetup.PreparedConfiguredFacts, error) {
			key, err := signer(ctx)
			if err != nil || key == nil {
				return incussetup.PreparedConfiguredFacts{}, adminview.ErrConfiguration
			}
			return target.ObservePreparedConfigured(ctx, key, baseline, pin, stillAuthorized)
		},
	}
}

func preparedVerifiedAttempt(id string, attempt admission.IncusSetupAttempt) bool {
	digest, err := hex.DecodeString(attempt.Digest)
	return attempt.Target == id && attempt.Status == "verified" && err == nil && len(digest) == sha256.Size &&
		hex.EncodeToString(digest) == attempt.Digest && attempt.Digest != strings.Repeat("0", 64)
}

func (o *preparedConfiguredObserver) observe(ctx context.Context, report incussetup.Report, attempt admission.IncusSetupAttempt) (adminview.IncusSetupPreparedDiagnostic, bool) {
	var absent adminview.IncusSetupPreparedDiagnostic
	if ctx == nil || ctx.Err() != nil || report.Outcome != "observed" || report.State != "configured" ||
		report.RootStorageDriver != "dir" || report.Eligible == nil || *report.Eligible ||
		!preparedVerifiedAttempt(o.id, attempt) {
		return absent, false
	}
	before, err := o.current(ctx)
	if err != nil || before.attempt != attempt || !before.baseline.Valid(time.Now()) ||
		len(before.der) == 0 || len(before.der) > 8192 {
		return absent, false
	}
	pin := incussetup.PreparedConfiguredPin{
		Listen: o.listen, LeafSHA256: fmtPreparedLeafDigest(before.der), ServerVersion: report.Version,
	}
	if pin.LeafSHA256 != report.Certificate || pin.ServerVersion == "" {
		return absent, false
	}
	ctx, cancel := context.WithDeadline(ctx, before.baseline.ExpiresAt)
	defer cancel()
	stillAuthorized := func(scope context.Context) bool {
		now, err := o.current(scope)
		return err == nil && scope.Err() == nil && now.baseline == before.baseline &&
			now.attempt == before.attempt && bytes.Equal(now.der, before.der)
	}
	if !stillAuthorized(ctx) {
		return absent, false
	}
	physical, err := o.physical(ctx, before.der)
	if err != nil || physical.leaf != pin.LeafSHA256 || physical.version != pin.ServerVersion ||
		physical.key == "" || physical.origin == "" || physical.scope == "" || physical.server == "" || !stillAuthorized(ctx) {
		return absent, false
	}
	facts, err := o.witness(ctx, before.baseline, pin, stillAuthorized)
	if err != nil || facts.LeafSHA256 != pin.LeafSHA256 || facts.ServerVersion != pin.ServerVersion ||
		facts.RootPool == "" || !stillAuthorized(ctx) {
		return absent, false
	}
	later, err := o.physical(ctx, before.der)
	if err != nil || later != physical || !stillAuthorized(ctx) {
		return absent, false
	}
	return adminview.IncusSetupPreparedDiagnostic{
		RootPool: facts.RootPool, IncusPackageVersion: before.baseline.IncusPackageVersion,
		DNSMasqBaseVersion: before.baseline.DNSMasqPackageVersion,
	}, true
}

func fmtPreparedLeafDigest(der []byte) string {
	digest := sha256.Sum256(der)
	return hex.EncodeToString(digest[:])
}

func newCommissionedPreparedConfiguredObserver(id, profile string, target incussetup.Target, clean *incusSetupCleanBaselineSource,
	anchor *setupAnchorSource, cfg incusSetupPreparedCommissioningConfig, restrictedSigner func(context.Context) (ssh.Signer, error),
) (*preparedConfiguredObserver, error) {
	if restrictedSigner == nil || !admission.ValidOnboardingProfileID(profile) {
		return nil, adminview.ErrConfiguration
	}
	files := cfg.files()
	if _, _, err := files.loadKeys(); err != nil {
		return nil, adminview.ErrConfiguration
	}
	if !cleanIssuanceSHA.MatchString(cfg.InterpreterSHA256) || !cleanIssuanceSHA.MatchString(cfg.RootCustodySHA256) ||
		!cleanIssuanceSHA.MatchString(cfg.ExecutionEnvelopeSHA256) || cfg.RootCustodySHA256 == cfg.ExecutionEnvelopeSHA256 {
		return nil, adminview.ErrConfiguration
	}
	observer := newPreparedConfiguredObserver(id, target, clean, anchor, restrictedSigner)
	if observer == nil {
		return nil, adminview.ErrConfiguration
	}
	frozenTarget := target
	bootstrap := *target.Bootstrap
	frozenTarget.Bootstrap = &bootstrap
	observer.witness = func(ctx context.Context, baseline incussetup.CleanBaseline, pin incussetup.PreparedConfiguredPin, stillAuthorized func(context.Context) bool) (incussetup.PreparedConfiguredFacts, error) {
		current, err := observer.current(ctx)
		if err != nil || current.baseline != baseline {
			return incussetup.PreparedConfiguredFacts{}, adminview.ErrConfiguration
		}
		src, err := files.source(incussetup.PreparedConfiguredCommissioningPins{
			TargetID:                id,
			ProfileID:               profile,
			SetupDigest:             current.attempt.Digest,
			InterpreterSHA256:       cfg.InterpreterSHA256,
			RootCustodySHA256:       cfg.RootCustodySHA256,
			ExecutionEnvelopeSHA256: cfg.ExecutionEnvelopeSHA256,
		}, observer, current)
		if err != nil {
			return incussetup.PreparedConfiguredFacts{}, adminview.ErrConfiguration
		}
		key, err := restrictedSigner(ctx)
		if err != nil || key == nil {
			return incussetup.PreparedConfiguredFacts{}, adminview.ErrConfiguration
		}
		return frozenTarget.ObservePreparedConfiguredCommissioned(ctx, key, baseline, pin, src, stillAuthorized)
	}
	return observer, nil
}

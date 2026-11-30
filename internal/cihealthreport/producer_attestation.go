package cihealthreport

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

const producerAttestationFormat = "garm-verified-junit-producer-v1"
const producerAttestationLifetime = 5 * time.Minute

// ProducerEnvelope binds a reviewed issuer's original-artifact claims to one
// exact attempt. Zero retry must have been explicitly parsed by the issuer.
type ProducerEnvelope struct {
	Attempt          cihealth.AttemptKey
	SignerGeneration uint64
	Issued, Expires  time.Time
	Claims           []ReviewedReportProducerClaim
}

// CanonicalProducerEnvelope is the versioned signing message. It is not a
// parser, remote enrollment API or authority to sign self-reported data.
func CanonicalProducerEnvelope(in ProducerEnvelope) ([]byte, error) {
	if !sourceAtom(in.Attempt.Source) || in.Attempt.RepositoryID <= 0 || in.Attempt.WorkflowID <= 0 ||
		in.Attempt.RunID <= 0 || in.Attempt.Attempt <= 0 || in.SignerGeneration == 0 ||
		in.Issued.IsZero() || !in.Expires.After(in.Issued) || in.Expires.Sub(in.Issued) > producerAttestationLifetime ||
		len(in.Claims) == 0 || len(in.Claims) > cihealth.MaxRetainedAttemptReports {
		return nil, ErrReportProducerPreflight
	}
	cases := 0
	for _, claim := range in.Claims {
		cases += len(claim.Cases)
		if claim.Job.Attempt != in.Attempt || !sourceAtom(claim.Shard) || len(claim.EntryName) > MaxReportManifestBytes/32 ||
			len(claim.Cases) > MaxCases || cases > 2048 {
			return nil, ErrReportProducerPreflight
		}
	}
	raw, err := json.Marshal(struct {
		Format string
		Body   ProducerEnvelope
	}{producerAttestationFormat, in})
	if err != nil || len(raw) > MaxReportManifestBytes {
		return nil, ErrReportProducerPreflight
	}
	return raw, nil
}

// producerSigner is a locally pinned per-attempt owner projection. The
// generation must change on replacement or revoke/re-enroll, even if the key
// did not change. No production issuance or owner registration is wired.
type producerSigner struct {
	public     [ed25519.PublicKeySize]byte
	generation uint64
}

type producerAttestationInput struct {
	scope     ReportScope
	manifest  ReportManifest
	envelope  ProducerEnvelope
	signature []byte
	// Both observations come from preconfigured independent authorities.
	// Neither may discover authority from supplied archive/claim material.
	signer func(cihealth.AttemptKey) (producerSigner, bool)
	jobs   func(cihealth.AttemptKey) ([]ObservedReportProducerJob, bool)
}

// ingestProducerArtifacts owns exactly one publication attempt, reading each
// pinned artifact once. Read must not follow any location supplied by the
// signer; an installed owner uses the existing enrolled CI ZIP reader.
// Publish must check current under its own publication locks before making
// output visible. Derived numbers and names are never input to admission.
func ingestProducerArtifacts(ctx context.Context, in producerAttestationInput,
	read func(context.Context, int64, int64, [32]byte) ([]byte, error),
	publish func(IngestedReports, func() bool) error) error {
	k := in.envelope.Attempt
	m := in.manifest
	if ctx == nil || ctx.Err() != nil || in.scope == nil || read == nil || publish == nil ||
		in.signer == nil || in.jobs == nil || len(in.signature) != ed25519.SignatureSize ||
		k != (cihealth.AttemptKey{Source: m.Source, RepositoryID: m.RepositoryID, WorkflowID: m.WorkflowID, RunID: m.RunID, Attempt: m.Attempt}) ||
		!in.scope.ReportIngestAuthorized(ctx, k) || ctx.Err() != nil {
		return ErrReportIngest
	}
	now := time.Now()
	if now.Before(in.envelope.Issued) || !now.Before(in.envelope.Expires) {
		return ErrReportIngest
	}
	signer, ok := in.signer(k)
	if !ok || signer.generation != in.envelope.SignerGeneration || signer.public == ([ed25519.PublicKeySize]byte{}) {
		return ErrReportIngest
	}
	raw, err := CanonicalProducerEnvelope(in.envelope)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(signer.public[:]), raw, in.signature) {
		return ErrReportIngest
	}
	seen, ok := in.jobs(k)
	if !ok || PreflightReviewedReportProducers(m, in.envelope.Claims, seen) != nil {
		return ErrReportIngest
	}
	seen = slices.Clone(seen)
	revoked := false
	current := func() bool {
		if revoked {
			return false
		}
		now := time.Now()
		if ctx.Err() != nil || now.Before(in.envelope.Issued) || !now.Before(in.envelope.Expires) ||
			!in.scope.ReportIngestAuthorized(ctx, k) {
			revoked = true
			return false
		}
		a, ok := in.signer(k)
		if !ok || a != signer {
			revoked = true
			return false
		}
		b, observed := in.jobs(k)
		revoked = !observed || !slices.Equal(b, seen) || ctx.Err() != nil
		return !revoked
	}
	var total int64
	for _, row := range m.Artifacts {
		total += row.ArchiveBytes
		if total > 8*MaxJUnitZIPBytes {
			return ErrReportIngest
		}
	}
	archives := make([]ReportArchive, 0, len(m.Artifacts))
	for _, row := range m.Artifacts {
		if !current() {
			return ErrReportIngest
		}
		raw, err := read(ctx, row.ArtifactID, row.ArchiveBytes, row.ArchiveSHA256)
		if err != nil || int64(len(raw)) != row.ArchiveBytes || !current() {
			return ErrReportIngest
		}
		archives = append(archives, ReportArchive{ArtifactID: row.ArtifactID, Bytes: slices.Clone(raw)})
	}
	report, err := IngestReports(ctx, IngestInput{Scope: in.scope, Manifest: m, Archives: archives})
	if err != nil || !current() || publish(report, current) != nil {
		return ErrReportIngest
	}
	return nil
}

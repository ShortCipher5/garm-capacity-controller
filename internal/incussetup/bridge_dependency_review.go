package incussetup

import (
	"context"
	"encoding/json"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	bridgeReviewLifetime   = 2 * time.Minute
	bridgeReviewInspectMax = 10 * time.Second
)

// BridgeDependencyReview is an opaque local preview lease. It is not an
// approval, an apply digest, or evidence of any completed package operation.
type BridgeDependencyReview struct {
	plan   BridgeDependencyPlan
	input  VerifiedBridgeDependencyInput
	start  time.Time
	expiry time.Time
}

// BridgeDependencyReviewPreview is operator display data only. The exact
// package artifact and its separately pinned input document are shown next
// to the canonical host-bound plan. PlanSHA256 is not an approval credential.
type BridgeDependencyReviewPreview struct {
	Status      string                `json:"status"`
	Applied     bool                  `json:"applied"`
	ExpiresAt   time.Time             `json:"expires_at"`
	InputSHA256 string                `json:"input_sha256"`
	PlanSHA256  string                `json:"plan_sha256"`
	Package     VerifiedBridgePackage `json:"package"`
	Plan        json.RawMessage       `json:"plan"`
}

// InspectBridgeDependencyReview reuses the configured setup target's pinned
// SSH inspection, with no prior approval or apply operation. The input must
// come from independently pinned evidence enrolled by the operator, never
// from a web-supplied pin. An apt hint is display data and is ignored here.
func (t Target) InspectBridgeDependencyReview(ctx context.Context, key ssh.Signer, targetID string, input VerifiedBridgeDependencyInput) (BridgeDependencyReview, error) {
	return t.inspectBridgeDependencyReview(ctx, targetID, input, time.Now, func(ctx context.Context) (Report, error) {
		return t.Run(ctx, key, nil)
	})
}

// The clock/inspection injection is private and only exposes the same target's
// read-only contract. Ordinary callers cannot submit a Report to mint a review.
func (t Target) inspectBridgeDependencyReview(ctx context.Context, targetID string, input VerifiedBridgeDependencyInput, now func() time.Time, inspect func(context.Context) (Report, error)) (BridgeDependencyReview, error) {
	var empty BridgeDependencyReview
	if ctx == nil || ctx.Err() != nil || !t.Valid() || !bridgeTargetIDPattern.MatchString(targetID) {
		return empty, ErrVerifiedBridgeInput
	}
	start := now()
	if !input.valid(start) || !bridgeCanonicalSHA256(input.DocumentSHA256()) {
		return empty, ErrVerifiedBridgeInput
	}
	ttl := bridgeReviewLifetime
	if until, ok := input.ValidUntil(); ok {
		ttl = min(ttl, until.Sub(start))
	}
	if ttl <= 0 {
		return empty, ErrVerifiedBridgeInput
	}
	expiry := start.Add(ttl)
	bounded, cancel := context.WithTimeout(ctx, min(bridgeReviewInspectMax, ttl))
	defer cancel()
	report, err := inspect(bounded)
	checked := now()
	if err != nil || bounded.Err() != nil || !bridgeReviewTimeWithin(checked, start, expiry) ||
		checked.Sub(start) >= bridgeReviewInspectMax || checked.Round(0).Sub(start.Round(0)) >= bridgeReviewInspectMax ||
		report.State != "pristine_missing_dnsmasq" || !report.valid("inspect", report.Nonce) ||
		!bridgeCanonicalSHA256(report.Nonce) || !bridgeCanonicalSHA256(report.Certificate) ||
		report.NativeArchitecture != input.architecture {
		return empty, ErrVerifiedBridgeInput
	}
	row := input.Package()
	plan, err := FreezeBridgeDependencyPlan(BridgeDependencyPlanInput{
		TargetID: targetID, Target: t, RecipeSHA256: RecipeHash(), ObservationNonce: report.Nonce,
		Daemon: BridgeDaemonObservation{State: report.State, CertificateSHA256: report.Certificate, Version: report.Version},
		NativeArchitecture: report.NativeArchitecture, ObservedAt: start, ExpiresAt: expiry,
		Packages: []BridgeDependencyPackage{{
			Name: row.Name, Architecture: row.Architecture, Version: row.Version,
			Before: BridgePackageAbsent, Action: BridgePackageInstall,
			Archive: DebianBridgeArchivePin{Suite: row.Suite, ReleaseSHA256: row.ReleaseSHA256,
				IndexSHA256: row.IndexSHA256, ArchiveSHA256: row.SHA256},
		}},
	}, checked)
	out := BridgeDependencyReview{plan: plan, input: input, start: start, expiry: expiry}
	if err != nil || bounded.Err() != nil || !out.current(now()) {
		return empty, ErrVerifiedBridgeInput
	}
	return out, nil
}

func bridgeReviewTimeWithin(now, start, expiry time.Time) bool {
	wall := now.Round(0)
	return !now.Before(start) && now.Before(expiry) &&
		!wall.Before(start.Round(0)) && wall.Before(expiry.Round(0))
}

func (r BridgeDependencyReview) current(now time.Time) bool {
	return bridgeReviewTimeWithin(now, r.start, r.expiry) && r.plan.Current(now) && r.input.valid(now)
}

// Preview returns a fresh independent display copy or refuses. It does not
// refresh the inspection or permit an action. Do not cache it as current.
func (r BridgeDependencyReview) Preview() (BridgeDependencyReviewPreview, bool) {
	return r.previewAt(time.Now())
}

func (r BridgeDependencyReview) previewAt(now time.Time) (BridgeDependencyReviewPreview, bool) {
	if !r.current(now) {
		return BridgeDependencyReviewPreview{}, false
	}
	return BridgeDependencyReviewPreview{
		Status: "review_only_not_applied", Applied: false, ExpiresAt: r.expiry.UTC(),
		InputSHA256: r.input.DocumentSHA256(), PlanSHA256: r.plan.ReviewDigest(),
		Package: r.input.Package(), Plan: json.RawMessage(r.plan.CanonicalJSON()),
	}, true
}

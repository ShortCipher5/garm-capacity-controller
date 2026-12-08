package incussetup

import (
	"context"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"golang.org/x/crypto/ssh"
)

const (
	bridgeReviewLifetime   = 2 * time.Minute
	bridgeReviewInspectMax = 10 * time.Second
)

// BridgeDependencyReview is an opaque local preview lease. It is not an
// approval, an application plan, or evidence of any package state or operation.
type BridgeDependencyReview struct {
	host            BridgeDependencyReviewHost
	input           VerifiedBridgeDependencyInput
	start           time.Time
	expiry          time.Time
	archiveVerified bool
}

// BridgeDependencyReviewHost identifies the authenticated inspection, not the
// package state. A missing executable does not establish a package is absent.
type BridgeDependencyReviewHost struct {
	Target             bridgePlanTarget        `json:"target"`
	RecipeSHA256       string                  `json:"recipe_sha256"`
	ObservationNonce   string                  `json:"observation_nonce"`
	Daemon             BridgeDaemonObservation `json:"daemon"`
	NativeArchitecture string                  `json:"native_architecture"`
}

// BridgeDependencyReviewPreview displays one independently reviewed candidate
// artifact only. This is not an action plan, install request, or approval.
type BridgeDependencyReviewPreview struct {
	Status                         string                     `json:"status"`
	Applied                        bool                       `json:"applied"`
	PackageStateInspectionRequired bool                       `json:"package_state_inspection_required"`
	ArchiveVerified                bool                       `json:"archive_verified,omitempty"`
	ObservedAt                     time.Time                  `json:"observed_at"`
	ExpiresAt                      time.Time                  `json:"expires_at"`
	RemainingMilliseconds          int64                      `json:"remaining_ms"`
	InputSHA256                    string                     `json:"input_sha256"`
	Package                        VerifiedBridgePackage      `json:"package"`
	Host                           BridgeDependencyReviewHost `json:"host"`
}

// InspectBridgeDependencyReview reuses the configured setup target's pinned
// SSH inspection, with no prior approval or apply operation. The input must
// come from server-owned, independently approved evidence import. Its digest
// must come from a separate server-owned enrollment, not an HTTP request or
// a digest computed from an untrusted upload. The opaque input validates shape
// and a matching pin; it does not independently authenticate its origin.
// The local APT hint cannot determine this candidate or the package state.
func (t Target) InspectBridgeDependencyReview(ctx context.Context, key ssh.Signer, targetID string, input VerifiedBridgeDependencyInput) (BridgeDependencyReview, error) {
	return t.inspectBridgeDependencyReview(ctx, targetID, input, time.Now, func(ctx context.Context) (Report, error) {
		return t.Run(ctx, key, nil)
	})
}

// InspectWithBridgeDependencyReview returns the ordinary diagnosis and, if
// possible, an informational package preview from that same authenticated
// inspection. A stale or incompatible input cannot block ordinary diagnosis.
// Evidence bytes and their independent pin still come from the deployment.
// The zero review never grants anything and does not invalidate the diagnosis.
func (t Target) InspectWithBridgeDependencyReview(ctx context.Context, key ssh.Signer, targetID string, input VerifiedBridgeDependencyInput) (Report, BridgeDependencyReview, error) {
	return t.inspectWithBridgeDependencyReview(ctx, targetID, input, time.Now, func(ctx context.Context) (Report, error) {
		return t.Run(ctx, key, nil)
	})
}

func (t Target) inspectWithBridgeDependencyReview(ctx context.Context, targetID string, input VerifiedBridgeDependencyInput, now func() time.Time, inspect func(context.Context) (Report, error)) (Report, BridgeDependencyReview, error) {
	if ctx == nil || ctx.Err() != nil {
		return Report{}, BridgeDependencyReview{}, Err
	}
	// The fixed SSH recipe requires a deadline even for callers outside the
	// setup handler. Its one ordinary read need not fail if evidence expires.
	bounded, cancel := context.WithTimeout(ctx, bridgeReviewInspectMax)
	defer cancel()
	start := now()
	report, err := inspect(bounded)
	if err != nil {
		return Report{}, BridgeDependencyReview{}, err
	}
	if bounded.Err() != nil {
		return Report{}, BridgeDependencyReview{}, Err
	}
	expiry, ok := t.bridgeDependencyReviewExpiry(targetID, input, start)
	if !ok {
		return report, BridgeDependencyReview{}, nil
	}
	review, _ := t.bindBridgeDependencyReview(bounded, targetID, input, start, expiry, now, report)
	return report, review, nil
}

// The clock/inspection injection is private and only exposes the same target's
// read-only contract. Ordinary callers cannot submit a Report to mint a review.
func (t Target) inspectBridgeDependencyReview(ctx context.Context, targetID string, input VerifiedBridgeDependencyInput, now func() time.Time, inspect func(context.Context) (Report, error)) (BridgeDependencyReview, error) {
	if ctx == nil || ctx.Err() != nil {
		return BridgeDependencyReview{}, ErrVerifiedBridgeInput
	}
	start := now()
	expiry, ok := t.bridgeDependencyReviewExpiry(targetID, input, start)
	if !ok {
		return BridgeDependencyReview{}, ErrVerifiedBridgeInput
	}
	bounded, cancel := context.WithTimeout(ctx, min(bridgeReviewInspectMax, expiry.Sub(start)))
	defer cancel()
	report, err := inspect(bounded)
	if err != nil {
		return BridgeDependencyReview{}, ErrVerifiedBridgeInput
	}
	return t.bindBridgeDependencyReview(bounded, targetID, input, start, expiry, now, report)
}

func (t Target) bridgeDependencyReviewExpiry(targetID string, input VerifiedBridgeDependencyInput, start time.Time) (time.Time, bool) {
	if !t.Valid() || !bridgeTargetIDPattern.MatchString(targetID) || !input.valid(start) || !bridgeCanonicalSHA256(input.DocumentSHA256()) {
		return time.Time{}, false
	}
	ttl := bridgeReviewLifetime
	if until, ok := input.ValidUntil(); ok {
		ttl = min(ttl, until.Sub(start))
	}
	return start.Add(ttl), ttl > 0
}

func (t Target) bindBridgeDependencyReview(ctx context.Context, targetID string, input VerifiedBridgeDependencyInput, start, expiry time.Time, now func() time.Time, report Report) (BridgeDependencyReview, error) {
	var empty BridgeDependencyReview
	checked := now()
	if ctx.Err() != nil || !bridgeReviewTimeWithin(checked, start, expiry) ||
		checked.Sub(start) >= bridgeReviewInspectMax || checked.Round(0).Sub(start.Round(0)) >= bridgeReviewInspectMax ||
		report.State != "pristine_missing_dnsmasq" || !report.valid("inspect", report.Nonce) ||
		!bridgeCanonicalSHA256(report.Nonce) || !bridgeCanonicalSHA256(report.Certificate) ||
		report.NativeArchitecture != input.architecture ||
		(!strings.HasPrefix(report.Version, "6.") && !strings.HasPrefix(report.Version, "7.")) {
		return empty, ErrVerifiedBridgeInput
	}
	hostKey, err := hostbootstrap.PublicKey(t.HostKey)
	if err != nil || !bridgeSSHFingerprint(t.AdminFingerprint) {
		return empty, ErrVerifiedBridgeInput
	}
	hostKeyFingerprint := ssh.FingerprintSHA256(hostKey)
	if hostKeyFingerprint == t.AdminFingerprint {
		return empty, ErrVerifiedBridgeInput
	}
	host := BridgeDependencyReviewHost{
		Target: bridgePlanTarget{ID: targetID, Address: t.Address, Port: t.Port, AdminUser: t.User,
			HostKeyFingerprint: hostKeyFingerprint, AdminKeyFingerprint: t.AdminFingerprint},
		RecipeSHA256: RecipeHash(), ObservationNonce: report.Nonce,
		Daemon:             BridgeDaemonObservation{State: report.State, CertificateSHA256: report.Certificate, Version: report.Version},
		NativeArchitecture: report.NativeArchitecture,
	}
	out := BridgeDependencyReview{host: host, input: input, start: start, expiry: expiry}
	if ctx.Err() != nil || !out.current(now()) {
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
	return bridgeReviewTimeWithin(now, r.start, r.expiry) && r.host.Target.ID != "" && r.input.valid(now)
}

// Preview returns a fresh independent display copy or refuses. It does not
// refresh the inspection, report package state, or permit an action. Do not
// cache it as current.
func (r BridgeDependencyReview) Preview() (BridgeDependencyReviewPreview, bool) {
	return r.previewAt(time.Now())
}

func (r BridgeDependencyReview) previewAt(now time.Time) (BridgeDependencyReviewPreview, bool) {
	if !r.current(now) {
		return BridgeDependencyReviewPreview{}, false
	}
	remaining := min(r.expiry.Sub(now), r.expiry.Round(0).Sub(now.Round(0))).Milliseconds()
	if remaining <= 0 {
		return BridgeDependencyReviewPreview{}, false
	}
	return BridgeDependencyReviewPreview{
		RemainingMilliseconds: remaining,
		Status:                "verified_candidate_pending_package_state", Applied: false,
		PackageStateInspectionRequired: true, ObservedAt: r.start.UTC(), ExpiresAt: r.expiry.UTC(),
		ArchiveVerified: r.archiveVerified,
		InputSHA256:     r.input.DocumentSHA256(), Package: r.input.Package(), Host: r.host,
	}, true
}

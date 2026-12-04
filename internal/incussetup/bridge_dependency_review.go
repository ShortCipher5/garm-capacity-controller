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
	host   BridgeDependencyReviewHost
	input  VerifiedBridgeDependencyInput
	start  time.Time
	expiry time.Time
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
	ObservedAt                     time.Time                  `json:"observed_at"`
	ExpiresAt                      time.Time                  `json:"expires_at"`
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
	if bounded.Err() != nil || !out.current(now()) {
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
	return BridgeDependencyReviewPreview{
		Status: "verified_candidate_pending_package_state", Applied: false,
		PackageStateInspectionRequired: true, ObservedAt: r.start.UTC(), ExpiresAt: r.expiry.UTC(),
		InputSHA256: r.input.DocumentSHA256(), Package: r.input.Package(), Host: r.host,
	}, true
}

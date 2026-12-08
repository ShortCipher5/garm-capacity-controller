package incussetup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// CleanBaseline is protected operator configuration, never supplied by
// a browser. Provision binds the independent per-host image issuance;
// image, profile and inspection pins describe provenance, not facts the
// live SSH recipe can reconstruct from a running machine.
type CleanBaseline struct {
	ProfileSHA256         string    `json:"profile_sha256"`
	ImageSHA256           string    `json:"image_sha256"`
	InspectionSHA256      string    `json:"inspection_sha256"`
	RecipeSHA256          string    `json:"recipe_sha256"`
	HostProvisionSHA256   string    `json:"host_provision_sha256"`
	MachineIDSHA256       string    `json:"machine_id_sha256"`
	BootID                string    `json:"boot_id"`
	IncusPackageVersion   string    `json:"incus_version"`
	DNSMasqPackageVersion string    `json:"dnsmasq_base_version"`
	IssuedAt              time.Time `json:"issued_at"`
	ExpiresAt             time.Time `json:"expires_at"`
}

var cleanBootID = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
var cleanIncusPackageVersion = regexp.MustCompile("^(?:[0-9]+:)?[67][.][0-9][0-9A-Za-z.+~-]*$")
var cleanDebianPackageVersion = regexp.MustCompile("^(?:[0-9]+:)?[0-9][0-9A-Za-z.+~-]*$")

func (b CleanBaseline) Valid(now time.Time) bool {
	return bridgeCanonicalSHA256(b.ProfileSHA256) && bridgeCanonicalSHA256(b.ImageSHA256) &&
		bridgeCanonicalSHA256(b.InspectionSHA256) && b.RecipeSHA256 == RecipeHash() &&
		bridgeCanonicalSHA256(b.HostProvisionSHA256) && bridgeCanonicalSHA256(b.MachineIDSHA256) &&
		cleanBootID.MatchString(b.BootID) && b.BootID != "00000000-0000-0000-0000-000000000000" &&
		len(b.IncusPackageVersion) <= 80 && cleanIncusPackageVersion.MatchString(b.IncusPackageVersion) && !strings.HasSuffix(b.IncusPackageVersion, "-") &&
		len(b.DNSMasqPackageVersion) <= 80 && cleanDebianPackageVersion.MatchString(b.DNSMasqPackageVersion) && !strings.HasSuffix(b.DNSMasqPackageVersion, "-") &&
		!b.IssuedAt.IsZero() && !now.Before(b.IssuedAt) && now.Before(b.ExpiresAt) &&
		b.ExpiresAt.Sub(b.IssuedAt) <= 24*time.Hour
}

type cleanBaselineWire struct {
	Baseline      CleanBaseline `json:"baseline"`
	ReviewNonce   string        `json:"review_nonce,omitempty"`
	ReviewReceipt string        `json:"review_receipt,omitempty"`
}

func validCleanInspection(r Report) bool {
	return bridgeCanonicalSHA256(r.CleanBaselineReceipt) && bridgeCanonicalSHA256(r.Nonce) &&
		r.Outcome == "observed" && r.State == "pristine" && r.Version != "" && r.valid("inspect", r.Nonce)
}

// A known nonpristine state may be displayed read-only under the same
// pinned issued target; absence of a clean receipt can never authorize it.
func validCleanDiagnostic(r Report) bool {
	if r.CleanBaselineReceipt != "" || !r.valid("inspect", r.Nonce) {
		return false
	}
	switch r.State {
	case "configured", "pristine_missing_dnsmasq", "manual_review", "unsupported":
		return true
	default:
		return false
	}
}

// CleanReview binds protected provisioning, the exact pinned SSH target,
// and the fresh remote inspection challenged by its previous nonce. The
// controller's existing confirmation window/journal still must be checked.
func (t Target) CleanReview(b CleanBaseline, r Report) string {
	if !t.Valid() || !b.Valid(time.Now()) || !validCleanInspection(r) {
		return ""
	}
	raw, err := json.Marshal([]any{"garm-tier2-clean-bootstrap-review/v1", t, t.Bootstrap, b, r.Nonce, r.Version, r.CleanBaselineReceipt})
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

// RunClean uses the same pinned SSH setup authority but requires a positive
// independently provisioned pristine baseline. It never falls back to an
// ordinary setup or package install, even after an uncertain remote result.
func (t Target) RunClean(ctx context.Context, key ssh.Signer, b CleanBaseline, previous *Report) (Report, error) {
	return t.runWithClean(ctx, key, previous, &b, (&net.Dialer{Timeout: 5 * time.Second}).DialContext)
}

// RunCleanGuarded rechecks the current server-owned authorization before
// contacting the pinned target and once more after authentication immediately
// before dispatch. The issued context and local recipe enforce their own
// expiry; an already-dispatched operation cannot be undone by later withdrawal.
func (t Target) RunCleanGuarded(ctx context.Context, key ssh.Signer, b CleanBaseline, previous *Report, stillAuthorized func(context.Context) bool) (Report, error) {
	if stillAuthorized == nil {
		return Report{}, Err
	}
	return t.runWithCleanGuard(ctx, key, previous, &b, (&net.Dialer{Timeout: 5 * time.Second}).DialContext, stillAuthorized)
}

// RunCleanReviewedSetup records the exact controller attempt on the host. A
// nil previous report selects read-only recovery of a completed host receipt.
func (t Target) RunCleanReviewedSetup(ctx context.Context, key ssh.Signer, b CleanBaseline, previous *Report, attempt string, stillAuthorized func(context.Context) bool) (Report, error) {
	if stillAuthorized == nil || !bridgeCanonicalSHA256(attempt) || (previous != nil && t.CleanReview(b, *previous) != attempt) {
		return Report{}, Err
	}
	return t.runWithSetupReceipt(ctx, key, previous, &b, (&net.Dialer{Timeout: 5 * time.Second}).DialContext, stillAuthorized, attempt, previous == nil)
}

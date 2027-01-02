//go:build linux

package admission

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirroster"
)

const (
	PostTerminalContinuationReviewVersion   = "post-terminal-continuation-review/v2"
	postTerminalContinuationPermitVersion   = "post-terminal-continuation-permit/v2"
	PostTerminalRecoveryRosterReviewVersion = "post-terminal-continuation-review/v3"
	postTerminalRecoveryRosterPermitVersion = "post-terminal-continuation-permit/v3"
)

// PostTerminalContinuationHostState is the original reviewer's independently
// measured classification of the permanent floor and successor journal.
// The evidence digest commits to retained, actual-site observations, not
// caller-supplied assertions. An absent marker or successor is represented
// only by the empty digest. No other plan or deletion is authorized.
type PostTerminalContinuationHostState struct {
	PoolID             string `json:"pool_id"`
	Host               string `json:"host"`
	BootID             string `json:"boot_id"`
	HostIdentitySHA256 string `json:"host_identity_sha256"`
	ReviewSHA256       string `json:"review_sha256"`
	FloorSHA256        string `json:"floor_sha256"`
	SuccessorSHA256    string `json:"successor_sha256"`
	Installed          bool   `json:"installed"`
	EvidenceSHA256     string `json:"evidence_sha256"`
}

// PostTerminalContinuationReview authenticates the unfinished exact original
// immutable plan. The original owner's approval must be historically valid
// but expired; the independent review is new. The held observation may be
// refreshed solely as current evidence, never as a replacement plan.
type PostTerminalContinuationReview struct {
	Version            string                              `json:"version"`
	PlanSHA256         string                              `json:"plan_sha256"`
	InitialApproval    PostTerminalOfflineApproval         `json:"initial_approval"`
	FreshHeldGateway   PostTerminalHeldGatewayReview       `json:"fresh_held_gateway"`
	CentralFloorSHA256 string                              `json:"central_floor_sha256"`
	HostStates         []PostTerminalContinuationHostState `json:"host_states"`
	EvidenceSHA256     string                              `json:"evidence_sha256"`
	Observed           int64                               `json:"observed_unix"`
	Signature          string                              `json:"signature_hex"`
	RecoveryRoster     *dirroster.Graph                    `json:"recovery_roster,omitempty"`
}

// A separate, short-lived owner permit binds the newly signed classification,
// not just the plan digest. This is neither the original approval nor a final
// live fencing witness and cannot be used in their domains.
type PostTerminalContinuationPermit struct {
	Version      string `json:"version"`
	PlanSHA256   string `json:"plan_sha256"`
	ReviewSHA256 string `json:"review_sha256"`
	Nonce        string `json:"nonce_hex"`
	Issued       int64  `json:"issued_unix"`
	Expires      int64  `json:"expires_unix"`
	Signature    string `json:"signature_hex"`
}

// The final independent witness sees both exact host floors and both exact
// successor journals, as well as the original matching central floor. This
// post-installation observation is distinct from preflight.
type PostTerminalContinuationWitness struct {
	Review                  PostTerminalContinuationReview      `json:"review"`
	Permit                  PostTerminalContinuationPermit      `json:"permit"`
	FinalHostStates         []PostTerminalContinuationHostState `json:"final_host_states"`
	FinalCentralFloorSHA256 string                              `json:"final_central_floor_sha256"`
	RecoveryPreflight       *PostTerminalRecoveryPreflight      `json:"recovery_preflight,omitempty"`
}

func continuationSigningBytes(domain string, value any) []byte {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	return append([]byte(domain+"\x00"), raw...)
}

func PostTerminalContinuationReviewSigningBytes(r PostTerminalContinuationReview) []byte {
	r.Signature = ""
	domain := "garm-post-terminal-continuation-review/v1"
	if r.Version == PostTerminalRecoveryRosterReviewVersion {
		domain = "garm-post-terminal-continuation-review/v3"
	}
	return continuationSigningBytes(domain, r)
}

func (r PostTerminalContinuationReview) Digest() string {
	domain := "garm-post-terminal-continuation-signed-review/v1"
	if r.Version == PostTerminalRecoveryRosterReviewVersion {
		domain = "garm-post-terminal-continuation-signed-review/v3"
	}
	raw := continuationSigningBytes(domain, r)
	if len(raw) == 0 {
		return ""
	}
	return evidenceDigest(raw)
}

func PostTerminalContinuationPermitSigningBytes(a PostTerminalContinuationPermit) []byte {
	a.Signature = ""
	domain := "garm-post-terminal-continuation-owner-permit/v1"
	if a.Version == postTerminalRecoveryRosterPermitVersion {
		domain = "garm-post-terminal-continuation-owner-permit/v3"
	}
	return continuationSigningBytes(domain, a)
}

func PostTerminalContinuationReviewerSigningBytes(w DIRRenewalWitness) []byte {
	w.PostTerminalSignature = ""
	domain := "garm-post-terminal-continuation-live-witness/v1"
	if w.PostTerminalContinuation != nil && w.PostTerminalContinuation.Review.Version == PostTerminalRecoveryRosterReviewVersion {
		domain = "garm-post-terminal-continuation-live-witness/v3"
	}
	return continuationSigningBytes(domain, w)
}

// Held review invariants cannot change. Only evidence inventories, their
// measurement time, supported new signing-window version and the authentic
// renewed reviewer signature may differ.
// Deep equality deliberately includes all slices, source metadata and pins.
func sameContinuationHeldReview(old, fresh *PostTerminalHeldGatewayReview) bool {
	if old == nil || fresh == nil || fresh.ObservedUnix <= old.ObservedUnix ||
		old.signingWindow() == 0 || fresh.signingWindow() < old.signingWindow() {
		return false
	}
	normalized := *fresh
	// Only a newly signed review may use the new bounded policy. A fresh
	// v2 observation can recover an immutable original v1 plan, without
	// altering the original plan, historical approval or any floor.
	normalized.Version = old.Version
	normalized.ObservedUnix = old.ObservedUnix
	normalized.Signature = old.Signature
	normalized.UnitInventorySHA256 = old.UnitInventorySHA256
	normalized.ProcessInventorySHA256 = old.ProcessInventorySHA256
	normalized.SocketInventorySHA256 = old.SocketInventorySHA256
	return reflect.DeepEqual(*old, normalized)
}

// Only the current held observation can be substituted for re-derivation.
// The immutable original plan and its approval floor remain byte-exact.
func SamePostTerminalContinuationPlan(original, current DIRRenewalPlan) bool {
	if !sameContinuationHeldReview(original.PostTerminalHeldGateway, current.PostTerminalHeldGateway) ||
		original.PostTerminal == nil || current.PostTerminal == nil || original.Reboot != nil || current.Reboot != nil {
		return false
	}
	// A structurally equivalent but unsigned fresh observation must never
	// be described as the same continuation plan. Native derivation checks
	// independent actual-site freshness against the operation clock as well.
	if !original.validHeldGateway(time.Unix(original.PostTerminalHeldGateway.ObservedUnix, 0)) ||
		!current.validHeldGateway(time.Unix(current.PostTerminalHeldGateway.ObservedUnix, 0)) {
		return false
	}
	current.PostTerminalHeldGateway = original.PostTerminalHeldGateway
	a, ae := json.Marshal(original)
	b, be := json.Marshal(current)
	return ae == nil && be == nil && bytes.Equal(a, b)
}

// Validate the exact two ordered host states against the original plan. This
// does not read a host; the original reviewer signs its independently observed
// classification. Distinct evidence digests prevent mixing the two records.
func continuationHostStates(p DIRRenewalPlan, states []PostTerminalContinuationHostState, final bool, seen map[string]bool) (bool, bool) {
	if len(states) != 2 || len(p.Next.BirthScopes) != 2 {
		return false, false
	}
	hosts := map[string]bool{}
	previous := ""
	partial := false
	for _, s := range states {
		b, ok := p.Next.PendingBirthScope(s.PoolID)
		if !ok || s.PoolID <= previous || s.Host != b.Scope.Host || s.BootID != b.BootID ||
			s.HostIdentitySHA256 != b.Scope.HostIdentitySHA256 || hosts[s.Host] ||
			!nonZeroDigest(s.EvidenceSHA256) || seen[s.EvidenceSHA256] {
			return false, false
		}
		expected := p.HostReview(s.PoolID, b).Digest()
		if !nonZeroDigest(expected) || s.ReviewSHA256 != expected ||
			(s.FloorSHA256 != "" && s.FloorSHA256 != expected) ||
			(s.SuccessorSHA256 != "" && (s.SuccessorSHA256 != expected || s.FloorSHA256 != expected)) ||
			s.Installed != (s.SuccessorSHA256 != "") ||
			(final && (s.FloorSHA256 != expected || s.SuccessorSHA256 != expected)) {
			return false, false
		}
		partial = partial || s.FloorSHA256 != ""
		previous = s.PoolID
		hosts[s.Host] = true
		seen[s.EvidenceSHA256] = true
	}
	return true, partial
}

func continuationOwnerReviewer(p DIRRenewalPlan) (ed25519.PublicKey, ed25519.PublicKey, bool) {
	if p.PostTerminal == nil || p.PostTerminal.GatewaySuccessorExclusion == nil {
		return nil, nil, false
	}
	owner, oe := hex.DecodeString(p.PostTerminalFencePublicKey)
	reviewer, re := hex.DecodeString(p.PostTerminal.GatewaySuccessorExclusion.ReviewPublicKey)
	if oe != nil || re != nil || len(owner) != ed25519.PublicKeySize || len(reviewer) != ed25519.PublicKeySize ||
		hex.EncodeToString(owner) != p.PostTerminalFencePublicKey ||
		hex.EncodeToString(reviewer) != p.PostTerminal.GatewaySuccessorExclusion.ReviewPublicKey ||
		bytes.Equal(owner, reviewer) {
		return nil, nil, false
	}
	return ed25519.PublicKey(owner), ed25519.PublicKey(reviewer), true
}

func continuationSignature(key ed25519.PublicKey, signing []byte, signature string) bool {
	sig, e := hex.DecodeString(signature)
	return len(key) == ed25519.PublicKeySize && len(signing) != 0 && e == nil && len(sig) == ed25519.SignatureSize &&
		hex.EncodeToString(sig) == signature && ed25519.Verify(key, signing, sig)
}

// Review and permit must expire before the earliest independently reviewed
// held observation or certificate horizon. Issued times cannot refresh them.
func (r PostTerminalContinuationReview) signingWindow() time.Duration {
	switch r.Version {
	case "post-terminal-continuation-review/v1":
		return postTerminalLegacySigningWindow
	case PostTerminalContinuationReviewVersion, PostTerminalRecoveryRosterReviewVersion:
		return postTerminalHeldReviewWindow
	default:
		return 0
	}
}

func (a PostTerminalContinuationPermit) signingWindow() time.Duration {
	switch a.Version {
	case "post-terminal-continuation-permit/v1":
		return postTerminalLegacySigningWindow
	case postTerminalContinuationPermitVersion, postTerminalRecoveryRosterPermitVersion:
		return postTerminalSigningWindow
	default:
		return 0
	}
}

func continuationReviewExpiry(p DIRRenewalPlan, r PostTerminalContinuationReview) time.Time {
	end := minTime(time.Unix(r.Observed, 0).Add(r.signingWindow()),
		time.Unix(r.FreshHeldGateway.ObservedUnix, 0).Add(r.FreshHeldGateway.signingWindow()))
	if p.PostTerminalValidThrough == nil {
		return time.Time{}
	}
	return minTime(end, p.PostTerminalValidThrough.Add(-24*time.Hour))
}

func continuationReviewValid(p DIRRenewalPlan, r PostTerminalContinuationReview, at time.Time) bool {
	owner, _, ok := continuationOwnerReviewer(p)
	issued := time.Unix(r.InitialApproval.Issued, 0)
	expired := time.Unix(r.InitialApproval.Expires, 0)
	observed := time.Unix(r.Observed, 0)
	if !ok || p.Reboot != nil || r.signingWindow() == 0 || !validRecoveryRosterReview(p, r) ||
		!nonZeroDigest(r.PlanSHA256) || r.PlanSHA256 != p.Digest() ||
		!nonZeroDigest(r.EvidenceSHA256) ||
		(r.CentralFloorSHA256 != "" && r.CentralFloorSHA256 != r.PlanSHA256) ||
		r.Observed <= 0 || observed.After(at) || observed.Before(expired) ||
		r.FreshHeldGateway.ObservedUnix < r.InitialApproval.Expires || r.FreshHeldGateway.ObservedUnix > r.Observed ||
		!sameContinuationHeldReview(p.PostTerminalHeldGateway, &r.FreshHeldGateway) ||
		!r.InitialApproval.verify(p, owner, issued, issued) || at.Before(expired) ||
		!at.Before(continuationReviewExpiry(p, r)) {
		return false
	}
	fresh := p
	fresh.PostTerminalHeldGateway = &r.FreshHeldGateway
	if !fresh.offlineApprovalPlanAt(owner, observed) || !fresh.offlineApprovalPlanAt(owner, at) ||
		!SamePostTerminalContinuationPlan(p, fresh) {
		return false
	}
	seen := map[string]bool{r.EvidenceSHA256: true}
	valid, partial := continuationHostStates(p, r.HostStates, false, seen)
	return valid && (partial || r.CentralFloorSHA256 != "")
}

// ValidPostTerminalContinuationReview is read-only: it validates the
// independent signature, evidence schema and freshness, not local marker I/O.
func ValidPostTerminalContinuationReview(p DIRRenewalPlan, r PostTerminalContinuationReview, now time.Time) bool {
	_, reviewer, ok := continuationOwnerReviewer(p)
	return ok && continuationReviewValid(p, r, now) &&
		continuationSignature(reviewer, PostTerminalContinuationReviewSigningBytes(r), r.Signature)
}

func SignPostTerminalContinuationReview(p DIRRenewalPlan, r PostTerminalContinuationReview, reviewer ed25519.PrivateKey, now time.Time) (PostTerminalContinuationReview, error) {
	_, expected, ok := continuationOwnerReviewer(p)
	if !ok || len(reviewer) != ed25519.PrivateKeySize || !bytes.Equal(reviewer.Public().(ed25519.PublicKey), expected) ||
		r.Signature != "" || !continuationReviewValid(p, r, now) {
		return PostTerminalContinuationReview{}, ErrRenewal
	}
	r.Signature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalContinuationReviewSigningBytes(r)))
	if !ValidPostTerminalContinuationReview(p, r, now) {
		return PostTerminalContinuationReview{}, ErrRenewal
	}
	return r, nil
}

func continuationPermitExpiry(p DIRRenewalPlan, r PostTerminalContinuationReview, issued time.Time, window time.Duration) time.Time {
	return minTime(continuationReviewExpiry(p, r), issued.Add(window))
}

func NewPostTerminalContinuationPermit(p DIRRenewalPlan, r PostTerminalContinuationReview, owner ed25519.PrivateKey, now time.Time) (PostTerminalContinuationPermit, error) {
	var a PostTerminalContinuationPermit
	expected, _, ok := continuationOwnerReviewer(p)
	issued := time.Unix(now.Unix(), 0).UTC()
	if !ok || issued.Unix() <= 0 || len(owner) != ed25519.PrivateKeySize ||
		!bytes.Equal(owner.Public().(ed25519.PublicKey), expected) ||
		!ValidPostTerminalContinuationReview(p, r, issued) {
		return a, ErrRenewal
	}
	version, window := postTerminalContinuationPermitVersion, postTerminalSigningWindow
	if r.Version == "post-terminal-continuation-review/v1" {
		version, window = "post-terminal-continuation-permit/v1", postTerminalLegacySigningWindow
	} else if r.Version == PostTerminalRecoveryRosterReviewVersion {
		version = postTerminalRecoveryRosterPermitVersion
	}
	end := continuationPermitExpiry(p, r, issued, window)
	if version != "post-terminal-continuation-permit/v1" && end.Before(issued.Add(window)) {
		return a, insufficientPostTerminalWindow(end)
	}
	expiry := end.Unix()
	if expiry <= issued.Unix() {
		return a, ErrRenewal
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return a, ErrRenewal
	}
	n := hex.EncodeToString(nonce[:])
	if !nonZeroDigest(n) || n == r.InitialApproval.Nonce {
		return a, ErrRenewal
	}
	a = PostTerminalContinuationPermit{Version: version,
		PlanSHA256: p.Digest(), ReviewSHA256: r.Digest(), Nonce: n,
		Issued: issued.Unix(), Expires: expiry}
	a.Signature = hex.EncodeToString(ed25519.Sign(owner, PostTerminalContinuationPermitSigningBytes(a)))
	if !continuationPermitValid(p, r, a, issued, now) {
		return PostTerminalContinuationPermit{}, ErrRenewal
	}
	return a, nil
}

func continuationPermitValid(p DIRRenewalPlan, r PostTerminalContinuationReview, a PostTerminalContinuationPermit, observed, at time.Time) bool {
	owner, _, ok := continuationOwnerReviewer(p)
	issued, expires := time.Unix(a.Issued, 0), time.Unix(a.Expires, 0)
	return ok && a.signingWindow() != 0 &&
		(a.Version == postTerminalRecoveryRosterPermitVersion) == (r.Version == PostTerminalRecoveryRosterReviewVersion) &&
		(a.Version != postTerminalRecoveryRosterPermitVersion || a.Expires-a.Issued == int64(postTerminalSigningWindow/time.Second)) && nonZeroDigest(a.PlanSHA256) &&
		a.PlanSHA256 == p.Digest() && nonZeroDigest(a.ReviewSHA256) && a.ReviewSHA256 == r.Digest() &&
		nonZeroDigest(a.Nonce) && a.Nonce != r.InitialApproval.Nonce &&
		a.Issued > 0 && a.Expires > a.Issued && !issued.After(observed) && !observed.After(at) &&
		at.Before(expires) && !expires.After(continuationPermitExpiry(p, r, issued, a.signingWindow())) &&
		ValidPostTerminalContinuationReview(p, r, issued) && ValidPostTerminalContinuationReview(p, r, at) &&
		continuationSignature(owner, PostTerminalContinuationPermitSigningBytes(a), a.Signature)
}

// ValidPostTerminalContinuationWitness checks the nested authorization and
// final host classifications. The enclosing fresh independent reviewer
// signature and real native central marker are separately required by the
// native witness verification path.
func ValidPostTerminalContinuationWitness(p DIRRenewalPlan, w PostTerminalContinuationWitness, observed, at time.Time) bool {
	if !continuationPermitValid(p, w.Review, w.Permit, observed, at) ||
		!freshBirth(at, observed) || w.FinalCentralFloorSHA256 != p.Digest() || !w.RecoveryPreflight.valid(p, w.Review.RecoveryRoster, observed) {
		return false
	}
	seen := map[string]bool{w.Review.EvidenceSHA256: true}
	if g := w.Review.RecoveryRoster; g != nil {
		seen[g.EvidenceSHA256] = true
	}
	for _, state := range w.Review.HostStates {
		seen[state.EvidenceSHA256] = true
	}
	valid, _ := continuationHostStates(p, w.FinalHostStates, true, seen)
	return valid
}

// ValidPostTerminalContinuationWitnessForReview authorizes only the original
// reviewer to sign the final live witness, not to commit the renewal.
func ValidPostTerminalContinuationWitnessForReview(p DIRRenewalPlan, w DIRRenewalWitness, now time.Time) bool {
	return w.PostTerminalSignature == "" && w.validPostTerminalContinuation(p, now)
}

// validPostTerminalContinuation is the common enclosing authorization check;
// w.PostTerminalSignature is independently checked by validPostTerminalSignature.
// Mixed signatures and legacy/offline permit fields cannot be accepted.
func (w DIRRenewalWitness) validPostTerminalContinuation(p DIRRenewalPlan, at time.Time) bool {
	return w.PostTerminalContinuation != nil && w.PostTerminalOfflineApproval == nil && p.Reboot == nil && w.Post == nil &&
		w.Signature == "" && w.Plan == p.Digest() &&
		nonZeroDigest(w.Fence) && nonZeroDigest(w.Queue) && w.Fence != w.Queue &&
		w.Installed == p.InstallationSHA &&
		ValidPostTerminalContinuationWitness(p, *w.PostTerminalContinuation, time.Unix(w.Observed, 0), at)
}

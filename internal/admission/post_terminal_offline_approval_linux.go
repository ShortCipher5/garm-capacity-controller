//go:build linux

package admission

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/ed25519key"
)

// Versioned, finite policy: legacy signed artifacts never gain extra
// validity on upgrade. The exact version is covered by the signature.
const (
	postTerminalLegacySigningWindow    = 15 * time.Minute
	postTerminalSigningWindow          = 30 * time.Minute
	postTerminalHeldReviewWindow       = 60 * time.Minute
	postTerminalOfflineApprovalVersion = "post-terminal-offline-approval/v2"
)

// ErrPostTerminalSigningWindow distinguishes an otherwise valid plan whose
// reviewed evidence or certificate horizon cannot accommodate a full v2 permit.
var ErrPostTerminalSigningWindow = errors.New("insufficient reviewed validity for a full 30-minute owner permit")

func insufficientPostTerminalWindow(expiry time.Time) error {
	return fmt.Errorf("%w; evidence deadline %s UTC; refresh independent review before retrying", ErrPostTerminalSigningWindow, expiry.UTC().Format(time.RFC3339))
}

func (a PostTerminalOfflineApproval) signingWindow() time.Duration {
	switch a.Version {
	case "post-terminal-offline-approval/v1":
		return postTerminalLegacySigningWindow
	case postTerminalOfflineApprovalVersion:
		return postTerminalSigningWindow
	default:
		return 0
	}
}

// PostTerminalOfflineApproval is an independently authorized, short-lived,
// single-generation permit over the exact full native plan (not a projection).
// It does NOT attest live fencing, queue state or installation. The original
// independent reviewer must sign a separate current witness containing this
// exact permit. The existing immutable full-plan floor, native generation
// transition and receipt seal remain the one-shot anti-replay boundary.
type PostTerminalOfflineApproval struct {
	Version   string `json:"version"`
	Plan      string `json:"plan_sha256"`
	Nonce     string `json:"nonce_hex"`
	Issued    int64  `json:"issued_unix"`
	Expires   int64  `json:"expires_unix"`
	Signature string `json:"signature_hex"`
}

func PostTerminalOfflineApprovalSigningBytes(a PostTerminalOfflineApproval) []byte {
	a.Signature = ""
	raw, _ := json.Marshal(a)
	return append([]byte("garm-post-terminal-renewal-owner-approval/v1\x00"), raw...)
}

// PostTerminalOfflineReviewerSigningBytes signs the full current witness,
// including the owner's signed permit, under a new, non-interchangeable
// domain. The legacy outer fence signature must remain absent.
func PostTerminalOfflineReviewerSigningBytes(w DIRRenewalWitness) []byte {
	w.PostTerminalSignature = ""
	raw, _ := json.Marshal(w)
	return append([]byte("garm-post-terminal-offline-permit-live-witness/v1\x00"), raw...)
}

func (p DIRRenewalPlan) offlineApprovalPlanAt(key ed25519.PublicKey, at time.Time) bool {
	if !p.validPostTerminalPlanAt(at) || !nonZeroDigest(p.Digest()) || !nonZeroDigest(p.RecipeSHA) ||
		!nonZeroDigest(p.InstallationSHA) || !nonZeroDigest(p.StockBinary) || !nonZeroDigest(p.PolicySHA) ||
		!ed25519key.ValidPublicKey(key) || hex.EncodeToString(key) != p.PostTerminalFencePublicKey ||
		!p.PostTerminalValidThrough.After(at.Add(24*time.Hour)) {
		return false
	}
	reviewer, err := hex.DecodeString(p.PostTerminal.GatewaySuccessorExclusion.ReviewPublicKey)
	if err != nil || !ed25519key.ValidPublicKey(reviewer) ||
		hex.EncodeToString(reviewer) != p.PostTerminal.GatewaySuccessorExclusion.ReviewPublicKey {
		return false
	}
	fencePin, reviewerPin := GatewaySuccessorReviewKeySHA256(key), GatewaySuccessorReviewKeySHA256(reviewer)
	if !nonZeroDigest(fencePin) || !nonZeroDigest(reviewerPin) || fencePin == reviewerPin ||
		reviewerPin != p.PostTerminal.GatewaySuccessorExclusion.ReviewKeySHA256 ||
		!separateRenewalKeys(p.Pins, fencePin) || !separateRenewalKeys(p.Pins, reviewerPin) {
		return false
	}
	for _, pin := range p.Pins {
		if !pin.ValidUntil.After(at) || !pin.ValidUntil.After(*p.PostTerminalValidThrough) ||
			slices.Contains(p.PostTerminalExpiredRoles, pin.Role) && pin.Previous == pin.Installed {
			return false
		}
	}
	if len(p.Readers) != len(p.Original.Spec.BirthScopes) {
		return false
	}
	for _, b := range p.Original.Spec.BirthScopes {
		reader := p.Readers[b.Scope.PoolID]
		if !nonZeroDigest(reader.EndpointSHA) || !nonZeroDigest(reader.ServerSPKI) {
			return false
		}
	}
	return true
}

func (p DIRRenewalPlan) offlineApprovalExpiry(issued time.Time, window time.Duration) time.Time {
	end := issued.Add(window)
	// A held-gateway review is part of the exact plan, including its original
	// observation and signature. Never extend it or permit a refreshed plan.
	if h := p.PostTerminalHeldGateway; h != nil {
		end = minTime(end, time.Unix(h.ObservedUnix, 0).Add(h.signingWindow()))
	}
	if p.PostTerminalValidThrough != nil {
		end = minTime(end, p.PostTerminalValidThrough.Add(-24*time.Hour))
	}
	return end
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// NewPostTerminalOfflineApproval is called only by the isolated owner
// workstation. The signature covers the complete native plan digest, not an
// arbitrary caller-supplied hash. The nonce and timestamps originate here.
func NewPostTerminalOfflineApproval(p DIRRenewalPlan, owner ed25519.PrivateKey, now time.Time) (PostTerminalOfflineApproval, error) {
	var a PostTerminalOfflineApproval
	issued := time.Unix(now.Unix(), 0).UTC()
	if len(owner) != ed25519.PrivateKeySize || issued.Unix() <= 0 ||
		!p.offlineApprovalPlanAt(owner.Public().(ed25519.PublicKey), issued) {
		return a, ErrRenewal
	}
	version, window := postTerminalOfflineApprovalVersion, postTerminalSigningWindow
	if h := p.PostTerminalHeldGateway; h != nil && h.Version == "held-gateway-review/v1" {
		version, window = "post-terminal-offline-approval/v1", postTerminalLegacySigningWindow
	}
	end := p.offlineApprovalExpiry(issued, window)
	if version == postTerminalOfflineApprovalVersion && end.Before(issued.Add(window)) {
		return a, insufficientPostTerminalWindow(end)
	}
	expiry := end.Unix()
	if expiry <= issued.Unix() {
		return a, ErrRenewal
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || !nonZeroDigest(hex.EncodeToString(nonce[:])) {
		return a, ErrRenewal
	}
	a = PostTerminalOfflineApproval{Version: version, Plan: p.Digest(),
		Nonce: hex.EncodeToString(nonce[:]), Issued: issued.Unix(), Expires: expiry}
	a.Signature = hex.EncodeToString(ed25519.Sign(owner, PostTerminalOfflineApprovalSigningBytes(a)))
	if !a.verify(p, owner.Public().(ed25519.PublicKey), issued, now.UTC()) {
		return PostTerminalOfflineApproval{}, ErrRenewal
	}
	return a, nil
}

func (a PostTerminalOfflineApproval) verify(p DIRRenewalPlan, owner ed25519.PublicKey, observed, at time.Time) bool {
	issued, expiry := time.Unix(a.Issued, 0), time.Unix(a.Expires, 0)
	if a.signingWindow() == 0 || !nonZeroDigest(a.Plan) || a.Plan != p.Digest() ||
		!nonZeroDigest(a.Nonce) || a.Issued <= 0 || a.Expires <= a.Issued ||
		issued.After(observed) || observed.After(at) || !at.Before(expiry) ||
		expiry.After(p.offlineApprovalExpiry(issued, a.signingWindow())) ||
		!p.offlineApprovalPlanAt(owner, issued) || !p.offlineApprovalPlanAt(owner, at) {
		return false
	}
	sig, err := hex.DecodeString(a.Signature)
	return err == nil && len(sig) == ed25519.SignatureSize && hex.EncodeToString(sig) == a.Signature &&
		ed25519.Verify(owner, PostTerminalOfflineApprovalSigningBytes(a), sig)
}

func (w DIRRenewalWitness) validPostTerminalOfflineApproval(p DIRRenewalPlan, key ed25519.PublicKey, at time.Time) bool {
	return w.PostTerminalOfflineApproval != nil && p.PostTerminal != nil && p.Reboot == nil && w.Post == nil &&
		w.Signature == "" && w.PostTerminalOfflineApproval.verify(p, key, time.Unix(w.Observed, 0), at)
}

// ValidPostTerminalOfflineWitnessForReview verifies an unsigned live witness
// before the original reviewer signs. The fresh 30-second window begins with
// this actual observation, not the earlier owner approval.
func (w DIRRenewalWitness) ValidPostTerminalOfflineWitnessForReview(p DIRRenewalPlan, now time.Time) bool {
	key, err := hex.DecodeString(p.PostTerminalFencePublicKey)
	return err == nil && w.PostTerminalSignature == "" && w.Plan == p.Digest() &&
		nonZeroDigest(w.Fence) && nonZeroDigest(w.Queue) && w.Fence != w.Queue &&
		w.Installed == p.InstallationSHA && freshBirth(now, time.Unix(w.Observed, 0)) &&
		w.validPostTerminalOfflineApproval(p, ed25519.PublicKey(key), now)
}

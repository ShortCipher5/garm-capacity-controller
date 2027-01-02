//go:build linux

package admission

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

// Invoked from the existing complete portable same-boot prior-history fixture,
// with the actual held-gateway recipe and its original reviewer signature.
func testPostTerminalOfflineApproval(t *testing.T, p DIRRenewalPlan, legacy DIRRenewalReceipt, owner, reviewer ed25519.PrivateKey) {
	t.Helper()
	issued := time.Unix(p.PostTerminalHeldGateway.ObservedUnix+60, 0)
	approval, err := NewPostTerminalOfflineApproval(p, owner, issued)
	if err != nil {
		t.Fatal("owner exact full plan approval refused", err)
	}
	if approval.Issued != issued.Unix() || approval.Expires != p.offlineApprovalExpiry(issued, approval.signingWindow()).Unix() ||
		approval.Plan != p.Digest() || !nonZeroDigest(approval.Nonce) {
		t.Fatal("permit did not preserve exact full plan and held review cutoff")
	}
	second, err := NewPostTerminalOfflineApproval(p, owner, issued)
	if err != nil || second.Nonce == approval.Nonce {
		t.Fatal("owner permit nonce not independently generated", err)
	}
	if _, err := NewPostTerminalOfflineApproval(p, reviewer, issued); err == nil {
		t.Fatal("reviewer signed owner permit")
	}
	if _, key, _ := ed25519.GenerateKey(rand.Reader); key != nil {
		if _, err := NewPostTerminalOfflineApproval(p, key, issued); err == nil {
			t.Fatal("unrelated signing key accepted")
		}
	}
	if _, err := NewPostTerminalOfflineApproval(p, owner, time.Unix(p.PostTerminalHeldGateway.ObservedUnix, 0).Add(p.PostTerminalHeldGateway.signingWindow())); err == nil {
		t.Fatal("permit generated at held review expiry")
	}
	at := issued.Add(2 * time.Minute)
	w := DIRRenewalWitness{Plan: p.Digest(), Fence: legacy.Witness.Fence, Queue: legacy.Witness.Queue,
		Installed: p.InstallationSHA, Observed: at.Unix(), PostTerminalOfflineApproval: &approval}
	if !w.ValidPostTerminalOfflineWitnessForReview(p, at) {
		t.Fatal("owner permit could not precede fresh reviewer observation")
	}
	review := func(plan DIRRenewalPlan, witness DIRRenewalWitness, applied time.Time) DIRRenewalReceipt {
		witness.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalOfflineReviewerSigningBytes(witness)))
		return DIRRenewalReceipt{Plan: plan, Witness: witness, Applied: applied}
	}
	r := review(p, w, at.Add(time.Second))
	if !r.ValidPostTerminalTransition() {
		t.Fatal("valid offline permit and fresh original reviewer witness refused")
	}
	// The old wire is byte-exact, including signing bytes and receipt digest.
	type legacyWitness struct {
		Plan                  string          `json:"plan_sha256"`
		Fence                 string          `json:"fence_receipt_sha256"`
		Queue                 string          `json:"empty_queue_receipt_sha256"`
		Installed             string          `json:"verified_installation_sha256"`
		Observed              int64           `json:"observed_unix"`
		Signature             string          `json:"signature_hex"`
		Post                  *RebootEvidence `json:"post_barrier,omitempty"`
		PostTerminalSignature string          `json:"post_terminal_signature,omitempty"`
	}
	lw := legacy.Witness
	old := legacyWitness{lw.Plan, lw.Fence, lw.Queue, lw.Installed, lw.Observed, lw.Signature, lw.Post, lw.PostTerminalSignature}
	oldReceipt, _ := json.Marshal(struct {
		Plan    DIRRenewalPlan `json:"plan"`
		Witness legacyWitness  `json:"witness"`
		Applied time.Time      `json:"applied_at"`
	}{legacy.Plan, old, legacy.Applied})
	actualReceipt, _ := json.Marshal(legacy)
	if !bytes.Equal(oldReceipt, actualReceipt) || legacy.Digest() != evidenceDigest(oldReceipt) {
		t.Fatal("legacy sealed receipt encoding changed")
	}
	old.Signature = ""
	body, _ := json.Marshal(old)
	if !bytes.Equal(PostTerminalFenceSigningBytes(lw), append([]byte("dir-old-writer-fenced-empty-queue-installed/v1\x00"), body...)) {
		t.Fatal("legacy fence domain or bytes changed")
	}
	old.PostTerminalSignature = ""
	body, _ = json.Marshal(old)
	if !bytes.Equal(PostTerminalRenewalSigningBytes(lw), append([]byte("garm-post-terminal-expired-leaf-renewal/v1\x00"), body...)) {
		t.Fatal("legacy reviewer domain or bytes changed")
	}
	// Resign the fresh witness after each substitution, so only the wrong
	// owner's authority, boundary, or signed plan causes the refusal.
	signPermit := func(a *PostTerminalOfflineApproval, key ed25519.PrivateKey) {
		a.Signature = hex.EncodeToString(ed25519.Sign(key, PostTerminalOfflineApprovalSigningBytes(*a)))
	}
	for name, change := range map[string]func(*PostTerminalOfflineApproval){
		"wrong version": func(a *PostTerminalOfflineApproval) { a.Version = "unknown"; signPermit(a, owner) },
		"wrong exact plan": func(a *PostTerminalOfflineApproval) {
			a.Plan = evidenceDigest([]byte("another plan"))
			signPermit(a, owner)
		},
		"wrong owner signature": func(a *PostTerminalOfflineApproval) { signPermit(a, reviewer) },
		"tampered nonce":        func(a *PostTerminalOfflineApproval) { a.Nonce = evidenceDigest([]byte("changed nonce")) },
		"zero nonce": func(a *PostTerminalOfflineApproval) {
			a.Nonce = hex.EncodeToString(make([]byte, 32))
			signPermit(a, owner)
		},
		"expired":              func(a *PostTerminalOfflineApproval) { a.Expires = at.Unix(); signPermit(a, owner) },
		"future issue":         func(a *PostTerminalOfflineApproval) { a.Issued = at.Add(time.Second).Unix(); signPermit(a, owner) },
		"extended held review": func(a *PostTerminalOfflineApproval) { a.Expires++; signPermit(a, owner) },
		"unsigned owner":       func(a *PostTerminalOfflineApproval) { a.Signature = "" },
	} {
		t.Run(name, func(t *testing.T) {
			a := approval
			change(&a)
			bad := w
			bad.PostTerminalOfflineApproval = &a
			if bad.ValidPostTerminalOfflineWitnessForReview(p, at) || review(p, bad, at.Add(time.Second)).ValidPostTerminalTransition() {
				t.Fatal("invalid owner approval accepted")
			}
		})
	}
	bad := r
	bad.Witness.PostTerminalSignature = ""
	if bad.ValidPostTerminalTransition() {
		t.Fatal("owner permit substituted for independent live signature")
	}
	bad = r
	bad.Witness.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(owner, PostTerminalOfflineReviewerSigningBytes(bad.Witness)))
	if bad.ValidPostTerminalTransition() {
		t.Fatal("owner signed the independent live reviewer witness")
	}
	bad = r
	bad.Witness.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalRenewalSigningBytes(bad.Witness)))
	if bad.ValidPostTerminalTransition() {
		t.Fatal("legacy reviewer domain accepted for offline permit")
	}
	mixed := w
	mixed.Signature = hex.EncodeToString(ed25519.Sign(owner, PostTerminalFenceSigningBytes(mixed)))
	if review(p, mixed, at.Add(time.Second)).ValidPostTerminalTransition() {
		t.Fatal("mixed legacy and offline witness accepted")
	}
	if review(p, w, at.Add(31*time.Second)).ValidPostTerminalTransition() {
		t.Fatal("owner approval extended 30-second live witness")
	}
	expiry := time.Unix(approval.Expires, 0)
	late := w
	late.Observed = expiry.Add(-time.Second).Unix()
	if !late.ValidPostTerminalOfflineWitnessForReview(p, expiry.Add(-time.Second)) ||
		review(p, late, expiry).ValidPostTerminalTransition() {
		t.Fatal("permit expiry was not enforced at native commit")
	}
	// A newly signed, seemingly equivalent held inventory changes the full
	// plan digest. Only a new independent owner permit may approve it.
	refreshed := p
	held := *p.PostTerminalHeldGateway
	held.ObservedUnix = issued.Unix()
	held.Signature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalHeldGatewaySigningBytes(held)))
	refreshed.PostTerminalHeldGateway = &held
	if !refreshed.validPostTerminalPlanAt(at) || refreshed.Digest() == p.Digest() {
		t.Fatal("test did not construct a changed, valid held-review plan")
	}
	wrong := w
	wrong.Plan = refreshed.Digest()
	if review(refreshed, wrong, at.Add(time.Second)).ValidPostTerminalTransition() {
		t.Fatal("owner permit accepted on refreshed held plan")
	}
	ordinary := p
	ordinary.PostTerminal = nil
	if _, err := NewPostTerminalOfflineApproval(ordinary, owner, issued); err == nil || w.validPostTerminalSignature(ordinary) {
		t.Fatal("non-post-terminal approval accepted")
	}
	reboot := p
	reboot.Reboot = &RebootReview{}
	if _, err := NewPostTerminalOfflineApproval(reboot, owner, issued); err == nil || w.validPostTerminalSignature(reboot) {
		t.Fatal("reboot approval accepted")
	}
}

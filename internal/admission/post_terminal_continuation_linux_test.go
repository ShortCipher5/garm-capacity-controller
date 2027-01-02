//go:build linux

package admission

import (
	"crypto/ed25519"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"
)

// Invoked by the portable, independently signed full prior-history fixture.
// No actual hosts, secrets or marker writes are used.
func testPostTerminalContinuation(t *testing.T, p DIRRenewalPlan, legacy DIRRenewalReceipt, owner, reviewer ed25519.PrivateKey) {
	t.Helper()
	pin := func(s string) string { return evidenceDigest([]byte("continuation-fixture/" + s)) }
	initial, e := NewPostTerminalOfflineApproval(p, owner, time.Unix(p.PostTerminalHeldGateway.ObservedUnix+60, 0))
	if e != nil {
		t.Fatal("initial immutable owner approval refused", e)
	}
	at := time.Unix(initial.Expires+10, 0)
	fresh := *p.PostTerminalHeldGateway
	fresh.Version = PostTerminalHeldGatewayReviewVersion
	fresh.ObservedUnix = at.Unix() - 1
	fresh.UnitInventorySHA256, fresh.ProcessInventorySHA256, fresh.SocketInventorySHA256 = pin("units"), pin("processes"), pin("sockets")
	fresh.Signature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalHeldGatewaySigningBytes(fresh)))
	current := p
	current.PostTerminalHeldGateway = &fresh
	if !SamePostTerminalContinuationPlan(p, current) || current.Digest() == p.Digest() {
		t.Fatal("fresh held evidence replaced immutable plan")
	}
	changedCurrent := current
	changedCurrent.PolicySHA = pin("wrong policy")
	if SamePostTerminalContinuationPlan(p, changedCurrent) {
		t.Fatal("altered plan accepted as same immutable plan")
	}
	states := []PostTerminalContinuationHostState{}
	for _, b := range p.Next.BirthScopes {
		h := p.HostReview(b.Scope.PoolID, b).Digest()
		states = append(states, PostTerminalContinuationHostState{PoolID: b.Scope.PoolID, Host: b.Scope.Host, BootID: b.BootID, HostIdentitySHA256: b.Scope.HostIdentitySHA256, ReviewSHA256: h, EvidenceSHA256: pin("preflight/" + b.Scope.PoolID)})
	}
	slices.SortFunc(states, func(a, b PostTerminalContinuationHostState) int { return strings.Compare(a.PoolID, b.PoolID) })
	// Simulate one irreversible marker, with its successor not yet committed.
	states[0].FloorSHA256 = states[0].ReviewSHA256
	unsigned := PostTerminalContinuationReview{Version: PostTerminalContinuationReviewVersion, PlanSHA256: p.Digest(), InitialApproval: initial,
		FreshHeldGateway: fresh, HostStates: states, EvidenceSHA256: pin("site-observation"), Observed: at.Unix()}
	r, e := SignPostTerminalContinuationReview(p, unsigned, reviewer, at)
	if e != nil || !ValidPostTerminalContinuationReview(p, r, at) {
		t.Fatalf("valid matching partial-floor review refused: %v (fresh valid=%v original=%v host=%v)", e, current.validPostTerminalPlanAt(at), p.validPostTerminalPlanAt(time.Unix(initial.Issued, 0)), states)
	}
	if _, e = SignPostTerminalContinuationReview(p, unsigned, owner, at); e == nil {
		t.Fatal("owner signed independent review")
	}
	if _, e = NewPostTerminalContinuationPermit(p, r, reviewer, at); e == nil {
		t.Fatal("reviewer signed owner continuation permit")
	}
	permit, e := NewPostTerminalContinuationPermit(p, r, owner, at.Add(time.Second))
	if e != nil || permit.PlanSHA256 != p.Digest() || permit.ReviewSHA256 != r.Digest() || permit.Nonce == initial.Nonce {
		t.Fatal("new owner permit did not bind original plan and fresh exact signed review", e)
	}
	late := at.Add(16 * time.Minute)
	if !ValidPostTerminalContinuationReview(p, r, late) ||
		!continuationPermitValid(p, r, permit, late, late) {
		t.Fatal("new review and permit rejected inside thirty-minute window")
	}
	if ValidPostTerminalContinuationReview(p, r, time.Unix(fresh.ObservedUnix, 0).Add(60*time.Minute)) {
		t.Fatal("continuation review outlived held-review cutoff")
	}
	if _, err := NewPostTerminalContinuationPermit(p, r, owner, at.Add(31*time.Minute)); err == nil {
		t.Fatal("short v2 continuation permit issued")
	}
	legacyReview := r
	legacyReview.Version = "post-terminal-continuation-review/v1"
	legacyReview.Signature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalContinuationReviewSigningBytes(legacyReview)))
	if ValidPostTerminalContinuationReview(p, legacyReview, late) {
		t.Fatal("historic continuation review silently gained v2 time")
	}
	second, e := NewPostTerminalContinuationPermit(p, r, owner, at.Add(time.Second))
	if e != nil || second.Nonce == permit.Nonce {
		t.Fatal("nonce not independently minted")
	}
	final := slices.Clone(states)
	for i := range final {
		final[i].FloorSHA256 = final[i].ReviewSHA256
		final[i].SuccessorSHA256 = final[i].ReviewSHA256
		final[i].Installed = true
		final[i].EvidenceSHA256 = pin("final/" + final[i].PoolID)
	}
	witness := PostTerminalContinuationWitness{Review: r, Permit: permit, FinalHostStates: final, FinalCentralFloorSHA256: p.Digest()}
	observed := at.Add(2 * time.Second)
	w := DIRRenewalWitness{Plan: p.Digest(), Fence: legacy.Witness.Fence, Queue: legacy.Witness.Queue, Installed: p.InstallationSHA,
		Observed: observed.Unix(), PostTerminalContinuation: &witness}
	if !ValidPostTerminalContinuationWitnessForReview(p, w, observed) {
		t.Fatal("fresh reviewer witness refused")
	}
	signed := func(w DIRRenewalWitness, applied time.Time) DIRRenewalReceipt {
		w.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalContinuationReviewerSigningBytes(w)))
		return DIRRenewalReceipt{Plan: p, Witness: w, Applied: applied}
	}
	receipt := signed(w, observed.Add(time.Second))
	if !receipt.ValidPostTerminalTransition() || receipt.Plan.Digest() != p.Digest() {
		t.Fatal("native continuation receipt invalid or re-pinned immutable floor")
	}
	t.Run("exact v3 roster same-plan recovery", func(t *testing.T) {
		testPostTerminalRecoveryRoster(t, p, legacy, owner, reviewer, r, at)
	})
	if signed(w, observed.Add(31*time.Second)).ValidPostTerminalTransition() {
		t.Fatal("live observation window extended")
	}
	bad := receipt
	bad.Witness.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalOfflineReviewerSigningBytes(bad.Witness)))
	if bad.ValidPostTerminalTransition() {
		t.Fatal("ordinary owner permit witness domain reusable")
	}
	bad = receipt
	bad.Witness.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(owner, PostTerminalContinuationReviewerSigningBytes(bad.Witness)))
	if bad.ValidPostTerminalTransition() {
		t.Fatal("owner substituted original reviewer")
	}
	mixed := w
	mixed.PostTerminalOfflineApproval = &initial
	if signed(mixed, observed.Add(time.Second)).ValidPostTerminalTransition() {
		t.Fatal("mixed old approval accepted")
	}
	mixed = w
	mixed.Signature = pin("legacy outer signature")
	if signed(mixed, observed.Add(time.Second)).ValidPostTerminalTransition() {
		t.Fatal("mixed legacy signature accepted")
	}
	// Independently sign each tampered review to exercise boundary checks
	// rather than merely signature mismatch.
	for name, mutate := range map[string]func(*PostTerminalContinuationReview){
		"no irreversible host or central floor": func(v *PostTerminalContinuationReview) { v.HostStates[0].FloorSHA256 = "" },
		"wrong central floor":                   func(v *PostTerminalContinuationReview) { v.CentralFloorSHA256 = pin("alternate-floor") },
		"wrong host floor":                      func(v *PostTerminalContinuationReview) { v.HostStates[0].FloorSHA256 = pin("alternate-host-floor") },
		"successor without floor": func(v *PostTerminalContinuationReview) {
			v.HostStates[1].SuccessorSHA256 = v.HostStates[1].ReviewSHA256
			v.HostStates[1].Installed = true
		},
		"duplicate host":                  func(v *PostTerminalContinuationReview) { v.HostStates[1] = v.HostStates[0] },
		"wrong boot":                      func(v *PostTerminalContinuationReview) { v.HostStates[0].BootID = "wrong" },
		"wrong identity":                  func(v *PostTerminalContinuationReview) { v.HostStates[0].HostIdentitySHA256 = pin("wrong-machine") },
		"wrong review pin":                func(v *PostTerminalContinuationReview) { v.HostStates[0].ReviewSHA256 = pin("wrong-host-review") },
		"duplicate evidence":              func(v *PostTerminalContinuationReview) { v.HostStates[0].EvidenceSHA256 = v.EvidenceSHA256 },
		"bad historical permit signature": func(v *PostTerminalContinuationReview) { v.InitialApproval.Signature = "" },
		"wrong plan digest":               func(v *PostTerminalContinuationReview) { v.PlanSHA256 = current.Digest() },
		"reordered pools": func(v *PostTerminalContinuationReview) {
			v.HostStates[0], v.HostStates[1] = v.HostStates[1], v.HostStates[0]
		},
		"changed held recipe": func(v *PostTerminalContinuationReview) {
			v.FreshHeldGateway.HeldPlanSHA256 = pin("changed recipe")
			v.FreshHeldGateway.Signature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalHeldGatewaySigningBytes(v.FreshHeldGateway)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := unsigned
			x.HostStates = slices.Clone(unsigned.HostStates)
			mutate(&x)
			if _, e := SignPostTerminalContinuationReview(p, x, reviewer, at); e == nil {
				t.Fatal("invalid continuation review signed")
			}
			x.Signature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalContinuationReviewSigningBytes(x)))
			if ValidPostTerminalContinuationReview(p, x, at) {
				t.Fatal("invalid signed continuation review accepted")
			}
		})
	}
	for name, mutate := range map[string]func(*PostTerminalContinuationWitness){
		"missing final host floor": func(v *PostTerminalContinuationWitness) { v.FinalHostStates[1].FloorSHA256 = "" },
		"missing final successor": func(v *PostTerminalContinuationWitness) {
			v.FinalHostStates[1].SuccessorSHA256 = ""
			v.FinalHostStates[1].Installed = false
		},
		"wrong final central floor": func(v *PostTerminalContinuationWitness) { v.FinalCentralFloorSHA256 = "" },
		"reused preflight evidence": func(v *PostTerminalContinuationWitness) {
			v.FinalHostStates[1].EvidenceSHA256 = v.Review.HostStates[0].EvidenceSHA256
		},
		"duplicate final evidence": func(v *PostTerminalContinuationWitness) {
			v.FinalHostStates[1].EvidenceSHA256 = v.FinalHostStates[0].EvidenceSHA256
		},
		"tampered permit nonce": func(v *PostTerminalContinuationWitness) { v.Permit.Nonce = pin("wrong nonce") },
		"initial nonce reused": func(v *PostTerminalContinuationWitness) {
			v.Permit.Nonce = initial.Nonce
			v.Permit.Signature = hex.EncodeToString(ed25519.Sign(owner, PostTerminalContinuationPermitSigningBytes(v.Permit)))
		},
		"expired permit": func(v *PostTerminalContinuationWitness) {
			v.Permit.Expires = observed.Unix()
			v.Permit.Signature = hex.EncodeToString(ed25519.Sign(owner, PostTerminalContinuationPermitSigningBytes(v.Permit)))
		},
		"permit extended": func(v *PostTerminalContinuationWitness) {
			v.Permit.Expires++
			v.Permit.Signature = hex.EncodeToString(ed25519.Sign(owner, PostTerminalContinuationPermitSigningBytes(v.Permit)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := witness
			x.FinalHostStates = slices.Clone(witness.FinalHostStates)
			mutate(&x)
			bad := w
			bad.PostTerminalContinuation = &x
			if ValidPostTerminalContinuationWitnessForReview(p, bad, observed) || signed(bad, observed.Add(time.Second)).ValidPostTerminalTransition() {
				t.Fatal("invalid final witness accepted")
			}
		})
	}
}

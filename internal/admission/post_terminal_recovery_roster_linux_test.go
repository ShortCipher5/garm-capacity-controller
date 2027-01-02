//go:build linux

package admission

import (
	"crypto/ed25519"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirroster"
)

func testPostTerminalRecoveryRoster(t *testing.T, p DIRRenewalPlan, legacy DIRRenewalReceipt, owner, reviewer ed25519.PrivateKey, old PostTerminalContinuationReview, at time.Time) {
	t.Helper()
	pin := func(s string) string { return evidenceDigest([]byte("recovery-roster-test/" + s)) }
	g := makeFixtureRecoveryGraph(t, p, pin)
	r := old
	r.Version = PostTerminalRecoveryRosterReviewVersion
	r.Signature = ""
	r.RecoveryRoster = &g
	r.CentralFloorSHA256 = p.Digest()
	r.HostStates = slices.Clone(old.HostStates)
	for i := range r.HostStates {
		l := &r.HostStates[i]
		l.FloorSHA256 = l.ReviewSHA256
		l.SuccessorSHA256 = l.ReviewSHA256
		l.Installed = true
	}
	r, e := SignPostTerminalContinuationReview(p, r, reviewer, at)
	if e != nil {
		t.Fatal("exact v3 review", e)
	}
	permit, e := NewPostTerminalContinuationPermit(p, r, owner, at.Add(time.Second))
	if e != nil || permit.Expires-permit.Issued != 1800 || permit.Version != postTerminalRecoveryRosterPermitVersion {
		t.Fatal("full v3 permit", e)
	}
	a := PostTerminalRecoveryAuthorization{p, r, permit}
	if !a.Valid(at.Add(2*time.Second)) || a.Valid(time.Unix(permit.Expires, 0)) {
		t.Fatal("v3 permit freshness")
	}
	for name, change := range map[string]func(*dirroster.Graph){
		"wrong plan":         func(x *dirroster.Graph) { x.PlanSHA256 = pin("different plan") },
		"wrong snapshot":     func(x *dirroster.Graph) { x.InstallationSHA256 = pin("different install") },
		"wrong floor":        func(x *dirroster.Graph) { x.HostReviewSHA256 = pin("different floor") },
		"wrong host":         func(x *dirroster.Graph) { x.Host = "other" },
		"wrong ledger inode": func(x *dirroster.Graph) { x.ApplierLedgerInode++ },
		"wrong helper":       func(x *dirroster.Graph) { x.IP.Executable = "/bin/sh" },
	} {
		t.Run(name, func(t *testing.T) {
			v := r
			c := g
			change(&c)
			v.RecoveryRoster = &c
			v.Signature = ""
			if _, e := SignPostTerminalContinuationReview(p, v, reviewer, at); e == nil {
				t.Fatal("unrelated graph authorized")
			}
		})
	}
	wrong := r
	wrong.RecoveryRoster = nil
	wrong.Signature = ""
	if _, e := SignPostTerminalContinuationReview(p, wrong, reviewer, at); e == nil {
		t.Fatal("v3 review missing supplement")
	}
	wrong = r
	wrong.Version = PostTerminalContinuationReviewVersion
	wrong.Signature = ""
	if _, e := SignPostTerminalContinuationReview(p, wrong, reviewer, at); e == nil {
		t.Fatal("legacy review admitted supplement")
	}
	wrong = r
	wrong.Signature = ""
	wrong.CentralFloorSHA256 = ""
	if _, e := SignPostTerminalContinuationReview(p, wrong, reviewer, at); e == nil {
		t.Fatal("v3 without original central floor")
	}
	x := g
	x.StockGeneration = pin("different generation")
	badAuth := a
	badAuth.Review.RecoveryRoster = &x
	if badAuth.Valid(at.Add(time.Second)) {
		t.Fatal("mutable supplement after signature")
	}
	oldPermit := permit
	oldPermit.Version = postTerminalContinuationPermitVersion
	oldPermit.Signature = hex.EncodeToString(ed25519.Sign(owner, PostTerminalContinuationPermitSigningBytes(oldPermit)))
	badAuth = a
	badAuth.Permit = oldPermit
	if badAuth.Valid(at.Add(time.Second)) {
		t.Fatal("old permit version authorized v3 graph")
	}

	start := at.Add(2 * time.Second)
	end := start.Add(4 * time.Second)
	pre := &PostTerminalRecoveryPreflight{Version: "post-terminal-roster-native-preflight/v1", PlanSHA256: p.Digest(), RosterSHA256: g.Digest(), Started: start, Completed: end,
		Nonce: pin("preflight nonce"), StockObserved: end, StockGeneration: g.StockGeneration, StockNonce: pin("stock preflight nonce"), StockEvidenceSHA256: pin("stock evidence")}
	for _, state := range r.HostStates {
		l := RecoveryLanePreflight{PoolID: state.PoolID, Host: state.Host, BootID: state.BootID, CommissionObserved: start.Add(time.Second), PhysicalObserved: start.Add(2 * time.Second),
			PhysicalEvidenceSHA256: pin("physical/" + state.PoolID), CommissionEvidenceSHA256: pin("commission/" + state.PoolID)}
		if state.PoolID == g.PoolID {
			l.RosterSHA256 = g.Digest()
			l.ProcessSHA256 = pin("B process")
		}
		pre.Lanes = append(pre.Lanes, l)
	}
	observed := end.Add(time.Second)
	final := slices.Clone(r.HostStates)
	for i := range final {
		final[i].EvidenceSHA256 = pin("final/" + final[i].PoolID)
	}
	w := DIRRenewalWitness{Plan: p.Digest(), Fence: legacy.Witness.Fence, Queue: legacy.Witness.Queue, Installed: p.InstallationSHA, Observed: observed.Unix(), PostTerminalContinuation: &PostTerminalContinuationWitness{Review: r, Permit: permit, FinalHostStates: final, FinalCentralFloorSHA256: p.Digest(), RecoveryPreflight: pre}}
	if !ValidPostTerminalContinuationWitnessForReview(p, w, observed) {
		t.Fatal("valid fresh preflight and final witness refused")
	}
	if ValidPostTerminalContinuationWitnessForReview(p, w, observed.Add(31*time.Second)) {
		t.Fatal("final witness got longer than 30s")
	}
	stale := *pre
	stale.Completed = start.Add(-time.Second)
	partial := *w.PostTerminalContinuation
	partial.RecoveryPreflight = &stale
	badW := w
	badW.PostTerminalContinuation = &partial
	if ValidPostTerminalContinuationWitnessForReview(p, badW, observed) {
		t.Fatal("stale preflight accepted")
	}
	partial.RecoveryPreflight = nil
	if ValidPostTerminalContinuationWitnessForReview(p, badW, observed) {
		t.Fatal("no preflight accepted")
	}
	w.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalContinuationReviewerSigningBytes(w)))
	receipt := DIRRenewalReceipt{Plan: p, Witness: w, Applied: observed.Add(5 * time.Second)}
	if !receipt.ValidPostTerminalTransitionAuthorization() || receipt.ValidPostTerminalTransition() {
		t.Fatal("authorization incorrectly became committed receipt")
	}
	// Native result is a new post-witness observation, not a replayed
	// preflight. This is a portable receipt fixture, not physical evidence.
	actual := slices.Clone(pre.Lanes)
	var actualB RecoveryLanePreflight
	for i := range actual {
		l := &actual[i]
		l.CommissionObserved = observed.Add(time.Second)
		l.PhysicalObserved = observed.Add(2 * time.Second)
		l.CommissionEvidenceSHA256 = pin("new commission/" + l.PoolID)
		l.PhysicalEvidenceSHA256 = pin("new physical/" + l.PoolID)
		if l.PoolID == g.PoolID {
			l.ProcessSHA256 = pin("new process")
			actualB = *l
		}
	}
	receipt.RecoveryInventory = &RecoveryInventoryReceipt{Host: g.Host, RosterSHA256: g.Digest(), ProcessSHA256: actualB.ProcessSHA256, PhysicalEvidenceSHA256: actualB.PhysicalEvidenceSHA256, CommissionEvidenceSHA256: actualB.CommissionEvidenceSHA256, PreflightSHA256: pre.Digest(), StockGeneration: g.StockGeneration, StockNonce: pin("new stock nonce"), StockEvidenceSHA256: pin("new stock receipt"), ObservedAt: actualB.PhysicalObserved, Lanes: actual, StockObserved: observed.Add(3 * time.Second)}
	if !receipt.ValidPostTerminalTransition() {
		t.Fatal("valid exact v3 receipt refused")
	}
	for name, mut := range map[string]func(*RecoveryInventoryReceipt){
		"old stock nonce":      func(v *RecoveryInventoryReceipt) { v.StockNonce = pre.StockNonce },
		"wrong graph":          func(v *RecoveryInventoryReceipt) { v.RosterSHA256 = pin("wrong graph") },
		"wrong preflight":      func(v *RecoveryInventoryReceipt) { v.PreflightSHA256 = pin("wrong preflight") },
		"missing paired route": func(v *RecoveryInventoryReceipt) { v.Lanes = v.Lanes[:1] },
		"replayed A commission": func(v *RecoveryInventoryReceipt) {
			v.Lanes[0].CommissionEvidenceSHA256 = pre.Lanes[0].CommissionEvidenceSHA256
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := *receipt.RecoveryInventory
			v.Lanes = slices.Clone(v.Lanes)
			mut(&v)
			q := receipt
			q.RecoveryInventory = &v
			if q.ValidPostTerminalTransition() {
				t.Fatal("tampered live receipt accepted")
			}
		})
	}
	if receipt.Plan.Digest() != p.Digest() {
		t.Fatal("original plan changed")
	}
}

func makeFixtureRecoveryGraph(t *testing.T, p DIRRenewalPlan, pin func(string) string) dirroster.Graph {
	t.Helper()
	b, ok := p.Next.PendingBirthScope(p.Next.BirthScopes[0].Scope.PoolID)
	for _, scope := range p.Next.BirthScopes {
		if scope.Scope.Host == p.PostTerminalHeldGateway.Host {
			b = scope
			ok = true
			break
		}
	}
	if !ok || b.Scope.Host != p.PostTerminalHeldGateway.Host {
		t.Fatal("fixture missing exact colocated scope")
	}
	g := dirroster.Graph{Version: dirroster.Version, PlanSHA256: p.Digest(), InstallationSHA256: p.InstallationSHA, LineageID: p.Next.LineageID, Host: b.Scope.Host, BootID: b.BootID, HostIdentitySHA256: b.Scope.HostIdentitySHA256, PoolID: b.Scope.PoolID, HostReviewSHA256: p.HostReview(b.Scope.PoolID, b).Digest(),
		InventoryConfigSHA256: pin("installed reader config"), EvidenceSHA256: pin("independent graph evidence"),
		Reader:           dirroster.ProcessRole{Executable: "/root/fixture/capacity-managed-garm", Cgroup: "/system.slice/reader.service", SHA256: pin("reader binary")},
		Applier:          dirroster.ProcessRole{Executable: "/root/fixture/capacity-ledger", Cgroup: "/system.slice/applier.service", SHA256: pin("applier binary")},
		Collector:        dirroster.ProcessRole{Executable: "/root/fixture/capacity-dir-lane-birth", Cgroup: "/system.slice/inventory.service", SHA256: pin("collector binary")},
		ReaderRecipePath: "/root/fixture/reader.json", ReaderRecipeSHA256: pin("recipe"), StockGeneration: pin("stock generation"), StockNetnsDevice: 4, StockNetnsInode: 10,
		ApplierSourcePath: "/root/fixture/ledger.db", ApplierIdentityPath: "/root/fixture/identity.json", ApplierConfigPath: "/root/fixture/config.json", ApplierConfigSHA256: pin("cfg"), ApplierOriginalPlanPath: "/root/fixture/plan.json", ApplierWitnessPath: "/root/fixture/witness.json", ApplierAuthorizationPath: "/root/fixture/auth.json",
		ApplierLedgerDevice: p.PostTerminal.LedgerDevice, ApplierLedgerInode: p.PostTerminal.LedgerInode, ApplierIdentityDevice: p.PostTerminal.IdentityDevice, ApplierIdentityInode: p.PostTerminal.IdentityInode,
		CollectorConfigPath: "/root/fixture/inventory.json", CollectorAuthorizationPath: "/root/fixture/auth.json", Nsenter: dirroster.FilePin{Executable: "/usr/bin/nsenter", SHA256: pin("nsenter")}, IP: dirroster.FilePin{Executable: "/usr/bin/ip", SHA256: pin("ip")}, NFT: dirroster.FilePin{Executable: "/usr/sbin/nft", SHA256: pin("nft")}}
	if g.Validate() != nil {
		t.Fatal("invalid graph fixture")
	}
	return g
}

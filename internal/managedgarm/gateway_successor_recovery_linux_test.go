//go:build linux

package managedgarm

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGatewaySuccessorPendingRecoveryRequiresExactHistoricalAndFreshLock(t *testing.T) {
	p, r, w, key := lockReviewFixture(t, true)
	lock := w.Prospective.GatewaySuccessorExclusion
	h := func(c string) string { return strings.Repeat(c, 64) }
	g := initialControllerURLGeneration{StockID: p.Candidate.GarmID, ControllerUUID: w.Status.ControllerID, BootID: "55555555-5555-4555-8555-555555555555", Namespace: "net:[1]", NamespaceInode: 1, NamespaceDev: 1, NetworkID: h("a"), PassthroughGeneration: h("b"), PIDs: [3]int{10, 11, 12}, Starts: [3]uint64{10, 11, 12}}
	// Use a real signed initial route fixture and preserve its stock/route
	// identity through the original and recovered successor generations.
	originalRoute, ca, certs, evidence, _, _, _, _ := initialURLReviewFixture(t)
	initialGeneration := g
	initialGeneration.PassthroughGeneration = h("e")
	initialGeneration.PIDs = [3]int{2, 3, 4}
	initialGeneration.Starts = [3]uint64{1, 2, 3}
	originalRoute.Generation = initialGeneration
	proof := initialFreshProofFixture(initialGeneration)
	proofDigest, err := initialFreshProofDigest(proof)
	if err != nil {
		t.Fatal(err)
	}
	for role, data := range evidence {
		var ev initialControllerURLRouteEvidence
		if err := json.Unmarshal(data, &ev); err != nil {
			t.Fatal(err)
		}
		ev.Generation = initialGeneration
		evidence[role] = exclusionJSON(ev)
	}
	initialRaw, initialSig, _, err := SignOfflineRouteReview(key, exclusionJSON(map[string]any{"generation": initialGeneration, "fresh_empty_stock_evidence_sha256": proofDigest, "fresh_stock_proof": proof}), evidence, certs, ca, nil, nil)
	if err != nil {
		t.Fatal("initial review fixture", err)
	}
	if err := json.Unmarshal(initialRaw, &originalRoute); err != nil {
		t.Fatal(err)
	}
	r.Original.Initial = hashBytes(initialRaw)
	r.Original.Generation = g
	// The original relay also expired after the original reviewed effect:
	// no fake renewal, and only read-only firewall measurement may continue.
	c := reviewStockConfig(t)
	c.Boundary = p.Original.Original.Enrollment.Boundary
	c.NetworkID = g.NetworkID
	c.ExpiresAt = lock.AcquiredAt.Add(17 * time.Minute).UTC().Truncate(time.Second).Format(time.RFC3339)
	p.Original.Relay.Config = c
	r.PlanSHA256 = p.digest()
	lock.PlanSHA256 = r.PlanSHA256
	w.Status.GatewaySuccessorExclusionHistory[0].Lock = *lock
	after := g
	after.PassthroughGeneration = h("c")
	after.PIDs[1], after.Starts[1] = 13, 13
	oldW := w
	copyProof := *w.Prospective
	oldW.Prospective = &copyProof
	oldW.ObservedAt = lock.AcquiredAt
	oldW.Prospective.ObservedAt = oldW.ObservedAt
	oldRaw := exclusionJSON(oldW)
	review := gatewaySuccessorReview{Observation: r, WriterSHA256: hashBytes(oldRaw), WriterAuditSequence: 41, Exclusion: lock, WriterObservedAt: oldW.ObservedAt, IssuedAt: lock.AcquiredAt.Add(time.Minute), ExpiresAt: lock.AcquiredAt.Add(15 * time.Minute)}
	oldReview := exclusionJSON(review)
	oldSig := ed25519.Sign(key, oldReview)
	intent := gatewaySuccessorReceipt{Plan: p, Observation: r, ReviewSHA256: hashBytes(oldReview)}
	intentPin := hashBytes(exclusionJSON(intent))
	_, f := enrollmentFixture(t)
	der, _ := x509.MarshalPKIXPublicKey(key.Public())
	if e := f.create("initial-controller-urls-intent.json", initialControllerURLIntent{Review: originalRoute, ReviewSHA256: r.Original.Initial, ReviewerSPKISHA256: hashBytes(der)}); e != nil {
		t.Fatal(e)
	}
	for name, data := range map[string][]byte{successorPrefix + "review.json": oldReview, successorPrefix + "review.sig": oldSig, successorPrefix + "writer.json": oldRaw, "controller-url-review-public.pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})} {
		if e := f.root.WriteFile(name, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := f.create(successorPrefix+"intent.json", intent); e != nil {
		t.Fatal(e)
	}
	stop := restartStep{Container: p.Original.Original.Enrollment.Boundary.ControllerID, Action: "stop"}
	start := restartStep{Container: p.Candidate.ControllerID, Action: "start"}
	for _, name := range []string{"0-pending.json", "0-ack.json"} {
		if e := f.create(successorPrefix+name, gatewaySuccessorEffect{intentPin, stop}); e != nil {
			t.Fatal(e)
		}
	}
	if _, _, e := pendingGatewaySuccessor(f, p); e == nil {
		t.Fatal("missing pending start accepted")
	}
	if e := f.create(successorPrefix+"1-pending.json", gatewaySuccessorEffect{intentPin, start}); e != nil {
		t.Fatal(e)
	}
	if got, pin, e := pendingGatewaySuccessor(f, p); e != nil || pin != intentPin || !reflect.DeepEqual(got, intent) {
		t.Fatal("exact pending state refused", e)
	}
	if _, _, e := verifyGatewaySuccessorReview(f, r, time.Now().UTC()); e == nil {
		t.Fatal("expired original effect authorized")
	}
	historical, _, e := historicalGatewaySuccessorReview(f, intent)
	if e != nil {
		t.Fatal("historical original signature refused", e)
	}
	if c.validate() == nil {
		t.Fatal("expired original relay accepted for live operations")
	}
	called := 0
	measure := func(_ context.Context, config StockEgressConfig, generation initialControllerURLGeneration, at time.Time) (string, error) {
		called++
		if config != c || generation != g || !at.Equal(review.IssuedAt) || config.validateAt(at) != nil || config.validate() == nil {
			t.Fatal("wrong config/generation/time or renewed live permission")
		}
		// Exercise the same exact nft policy validator on the unmodified
		// historical relay config; root/Docker/netns observation remains a
		// separate physical qualification.
		want, err := stockExpectedFirewall(config)
		if err != nil || stockFirewallPolicy(exclusionJSON(map[string]any{"nftables": want}), config) != nil {
			t.Fatal("exact original firewall refused", err)
		}
		return r.StockOnlyFirewallSHA256, nil
	}
	if pin, e := observeHistoricalRetainedStockFirewall(context.Background(), p, historical, measure); e != nil || pin != r.StockOnlyFirewallSHA256 || called != 1 {
		t.Fatal("expired historical relay refused for recovery observation", e)
	}
	for _, change := range []func(*GatewaySuccessorPlan){
		func(p *GatewaySuccessorPlan) { p.Original.Relay.Config.WriterEndpoint = "172.28.1.1:19440" },
		func(p *GatewaySuccessorPlan) { p.Original.Relay.Config.NetworkID = h("f") },
		func(p *GatewaySuccessorPlan) {
			p.Original.Relay.Config.ExpiresAt = historical.IssuedAt.UTC().Truncate(time.Second).Format(time.RFC3339)
		},
		func(p *GatewaySuccessorPlan) {
			p.Original.Relay.Config.ExpiresAt = historical.IssuedAt.Add(25 * time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
		},
		func(p *GatewaySuccessorPlan) { p.Original.Relay.Config.DestinationIPv4 = "127.0.0.1" },
	} {
		bad := p
		change(&bad)
		// Simulate a matching plan pin, so structural checks are independently
		// exercised even if an earlier signer made a malformed report.
		badReview := historical
		badReview.Observation.PlanSHA256 = bad.digest()
		if _, e := observeHistoricalRetainedStockFirewall(context.Background(), bad, badReview, measure); e == nil || called != 1 {
			t.Fatal("invalid historical config reached observation")
		}
	}
	if _, e := observeHistoricalRetainedStockFirewall(context.Background(), p, gatewaySuccessorReview{}, measure); e == nil || called != 1 {
		t.Fatal("unbound historical review reached observation")
	}
	obs := gatewaySuccessorRecoveryObservation{Version: successorRecoveryVersion, PlanSHA256: p.digest(), IntentSHA256: intentPin, OriginalReviewSHA256: intent.ReviewSHA256, OriginalReview: review, OriginalReviewSignature: oldSig, Generation: after, OldFinishedAt: review.IssuedAt.Add(time.Second), CandidateStartedAt: review.IssuedAt.Add(2 * time.Second)}
	for _, mutate := range []func(*gatewaySuccessorRecoveryObservation){func(o *gatewaySuccessorRecoveryObservation) { o.CandidateStartedAt = review.ExpiresAt }, func(o *gatewaySuccessorRecoveryObservation) { o.OldFinishedAt = review.IssuedAt.Add(-time.Second) }, func(o *gatewaySuccessorRecoveryObservation) { o.Generation.PIDs[0]++ }, func(o *gatewaySuccessorRecoveryObservation) { o.Generation.Starts[2]++ }, func(o *gatewaySuccessorRecoveryObservation) { o.OriginalReviewSHA256 = h("f") }} {
		q := obs
		mutate(&q)
		if _, _, e := SignGatewaySuccessorRecovery(key, exclusionJSON(q), exclusionJSON(w)); e == nil {
			t.Fatal("invalid recovery signed")
		}
	}
	signed, sig, e := SignGatewaySuccessorRecovery(key, exclusionJSON(obs), exclusionJSON(w))
	if e != nil {
		t.Fatal("fresh durable held lock recovery refused", e)
	}
	var rr gatewaySuccessorRecoveryReview
	_ = json.Unmarshal(signed, &rr)
	if _, _, e := SignGatewaySuccessorRecovery(key, exclusionJSON(obs), oldRaw); e == nil {
		t.Fatal("stale writer proof signed")
	}
	for name, data := range map[string][]byte{successorRecoveryPrefix + "review.json": signed, successorRecoveryPrefix + "review.sig": sig, successorRecoveryPrefix + "writer.json": exclusionJSON(w)} {
		if e := f.root.WriteFile(name, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if _, pin, e := verifyGatewaySuccessorRecovery(f, obs, time.Now().UTC()); e != nil || pin != hashBytes(signed) {
		t.Fatal("native signed recovery refused", e)
	}
	effects := 0
	if e := performGatewaySteps(context.Background(), f, intentPin, [2]restartStep{stop, start}, func(int) error { return nil }, func(context.Context, restartStep) error { effects++; return nil }, func(int) error { return nil }); e == nil || effects != 0 {
		t.Fatal("pending effect replay")
	}
	completed := intent
	completed.Generation = after
	completed.CompletedAt = rr.IssuedAt.Add(time.Nanosecond)
	completed.RecoverySHA256 = hashBytes(signed)
	if e := f.create(successorRecoveryPrefix+"complete.json", completed); e != nil {
		t.Fatal(e)
	}
	if got, e := readGatewaySuccessorCompletion(f); e != nil || !reflect.DeepEqual(got, completed) {
		t.Fatal("distinct receipt refused", e)
	}
	if _, e := f.root.Lstat(successorPrefix + "1-ack.json"); !os.IsNotExist(e) {
		t.Fatal("fabricated start acknowledgment")
	}
	ev := gatewaySuccessorTerminalEvidence{Version: terminalVersion, PlanSHA256: p.digest(), Outcome: "completed", ReceiptSHA256: completed.digest(), Lock: *lock, ObservedAt: time.Now().UTC(), Receipt: exclusionJSON(completed), Review: signed, ReviewSignature: sig}
	raw, signature, e := SignGatewaySuccessorRelease(key, exclusionJSON(ev))
	if e != nil {
		t.Fatal("native terminal recovery release refused", e)
	}
	var req admission.GatewaySuccessorExclusionRelease
	_ = json.Unmarshal(raw, &req)
	record := admission.GatewaySuccessorExclusionReleaseRecord{GatewaySuccessorExclusionRelease: req, Signature: hex.EncodeToString(signature), ReleasedAt: req.IssuedAt, AuditSequence: lock.AuditSequence + 1}
	if !admission.ValidateGatewaySuccessorExclusionRelease(*lock, record) {
		t.Fatal("existing writer release wire refused")
	}
	// The ordinary enrolled approval must consume the actual recovered receipt
	// and the independently signed completed release, without a fabricated
	// normal completion or any weakening of original audit-prefix checks.
	released := w
	releasedProof := *w.Prospective
	released.Prospective = &releasedProof
	released.ObservedAt = time.Now().UTC()
	released.Prospective.ObservedAt = released.ObservedAt
	released.Status.AuditSequence, released.Prospective.AuditSequence = record.AuditSequence, record.AuditSequence
	history := []admission.GatewaySuccessorExclusionEpoch{{Lock: *lock, Release: &record}}
	released.Status.GatewaySuccessorExclusionHistory, released.Prospective.GatewaySuccessorExclusionHistory = history, history
	released.Status.GatewaySuccessorExclusionRelease, released.Prospective.GatewaySuccessorExclusionRelease = &record, &record
	released.Prospective.AuditSuffix = append(append([]admission.ProspectivePilotAudit(nil), w.Prospective.AuditSuffix...), admission.ProspectivePilotAudit{Sequence: record.AuditSequence, Kind: admission.GatewaySuccessorExclusionReleasedAudit, LockID: lock.LockID})
	o := r.Original
	o.Generation = after
	o.GatewaySuccessorSHA256 = completed.digest()
	o.PlanSHA256 = h("a")
	for role, data := range evidence {
		var ev initialControllerURLRouteEvidence
		if err := json.Unmarshal(data, &ev); err != nil {
			t.Fatal(err)
		}
		ev.Generation = after
		ev.ObservedAt = released.ObservedAt
		evidence[role] = exclusionJSON(ev)
	}
	nextReview, nextSig, err := SignEnrolledReview(key, exclusionJSON(o), exclusionJSON(released), evidence, initialRaw, initialSig)
	if err != nil {
		t.Fatal("enrolled signed recovery continuation", err)
	}
	for name, data := range map[string][]byte{o.reviewPrefix() + "review.json": nextReview, o.reviewPrefix() + "review.sig": nextSig, o.reviewPrefix() + "writer.json": exclusionJSON(released)} {
		if err := f.root.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for role, data := range evidence {
		if err := f.root.WriteFile(o.reviewPrefix()+role+"-evidence.json", data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if pin, _, err := enrolledApproval(f, o); err != nil || pin != hashBytes(nextReview) {
		t.Fatal("recovered receipt rejected at enrolled approval", err)
	}
	// A completed and released observation-only successor can subsequently
	// qualify a wholly new same-boot generation. No historical effect or
	// release is replayed: the original receipt remains byte-for-byte.
	restarted := o
	restarted.GatewaySuccessorRestartFromSHA256 = after.PassthroughGeneration
	restarted.PlanSHA256 = h("b")
	restarted.Generation.PassthroughGeneration = h("d")
	restarted.Generation.Namespace, restarted.Generation.NamespaceInode = "net:[22]", 22
	restarted.Generation.PIDs = [3]int{20, 21, 22}
	restarted.Generation.Starts = [3]uint64{20, 21, 22}
	restarted.RestartFirstStartedAt = record.ReleasedAt.Add(time.Nanosecond).Format(time.RFC3339Nano)
	restarted.RestartLastStartedAt = record.ReleasedAt.Add(2 * time.Nanosecond).Format(time.RFC3339Nano)
	released.ObservedAt = time.Now().UTC()
	released.Prospective.ObservedAt = released.ObservedAt
	for role, data := range evidence {
		var ev initialControllerURLRouteEvidence
		if err := json.Unmarshal(data, &ev); err != nil {
			t.Fatal(err)
		}
		ev.Generation, ev.ObservedAt = restarted.Generation, released.ObservedAt
		evidence[role] = exclusionJSON(ev)
	}
	restartReview, restartSig, err := SignEnrolledReview(key, exclusionJSON(restarted), exclusionJSON(released), evidence, initialRaw, initialSig)
	if err != nil {
		t.Fatal("same-boot restart signed review", err)
	}
	for name, data := range map[string][]byte{restarted.reviewPrefix() + "review.json": restartReview, restarted.reviewPrefix() + "review.sig": restartSig, restarted.reviewPrefix() + "writer.json": exclusionJSON(released)} {
		if e := f.root.WriteFile(name, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	for role, data := range evidence {
		if e := f.root.WriteFile(restarted.reviewPrefix()+role+"-evidence.json", data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if pin, _, err := enrolledApproval(f, restarted); err != nil || pin != hashBytes(restartReview) {
		t.Fatal("native restart retained receipt approval", err)
	}
	for _, mutate := range []func(*enrolledObservation){
		func(v *enrolledObservation) { v.GatewaySuccessorRestartFromSHA256 = "" },
		func(v *enrolledObservation) { v.GatewaySuccessorRestartFromSHA256 = h("f") },
		func(v *enrolledObservation) { v.GatewaySuccessorSHA256 = h("f") },
		func(v *enrolledObservation) { v.RestartFirstStartedAt = "" },
		func(v *enrolledObservation) {
			v.RestartLastStartedAt = record.ReleasedAt.Add(time.Hour).Format(time.RFC3339Nano)
		},
		func(v *enrolledObservation) { v.Generation = after },
		func(v *enrolledObservation) { v.JournalIdentity = h("f") },
	} {
		v := restarted
		mutate(&v)
		if _, _, err := enrolledApproval(f, v); err == nil {
			t.Fatal("mutated restart witness accepted against retained signature")
		}
	}
	for _, mutate := range []func(*admission.PilotWriterObservation){
		func(w *admission.PilotWriterObservation) { w.ObservedAt = record.ReleasedAt },
		func(w *admission.PilotWriterObservation) { w.Status.PendingOperationCount++ },
		func(w *admission.PilotWriterObservation) { w.Status.ActiveGrantCount++ },
		func(w *admission.PilotWriterObservation) { w.Status.UnresolvedCreateCount++ },
		func(w *admission.PilotWriterObservation) { w.Status.HeldChargeCount++ },
		func(w *admission.PilotWriterObservation) { w.Status.GrantsPaused = false },
		func(w *admission.PilotWriterObservation) { w.Prospective.LedgerInode++ },
		func(w *admission.PilotWriterObservation) { w.Prospective.IdentityInode++ },
		func(w *admission.PilotWriterObservation) { w.Prospective.GatewaySuccessorExclusionRelease = nil },
		func(w *admission.PilotWriterObservation) {
			w.Prospective.GatewaySuccessorExclusionRelease.ReceiptSHA256 = h("f")
		},
		func(w *admission.PilotWriterObservation) {
			w.Prospective.GatewaySuccessorExclusionRelease.Outcome = "aborted-before-intent"
		},
	} {
		var v admission.PilotWriterObservation
		_ = json.Unmarshal(exclusionJSON(released), &v)
		mutate(&v)
		if _, _, e := SignEnrolledReview(key, exclusionJSON(restarted), exclusionJSON(v), evidence, initialRaw, initialSig); e == nil {
			t.Fatal("unsafe restart writer proof signed")
		}
	}
	if _, _, e := SignEnrolledReview(key, exclusionJSON(restarted), exclusionJSON(w), evidence, initialRaw, initialSig); e == nil {
		t.Fatal("held rather than completed writer lock signed")
	}
	// A previously valid route receipt cannot attest a newly started process.
	stale := map[string][]byte{}
	for role, raw := range evidence {
		var ev initialControllerURLRouteEvidence
		_ = json.Unmarshal(raw, &ev)
		ev.ObservedAt = record.ReleasedAt
		stale[role] = exclusionJSON(ev)
	}
	if _, _, e := SignEnrolledReview(key, exclusionJSON(restarted), exclusionJSON(released), stale, initialRaw, initialSig); e == nil {
		t.Fatal("pre-restart route evidence signed")
	}
	check := func() error { _, _, err := enrolledApproval(f, restarted); return err }
	before, err := f.root.ReadFile(successorRecoveryPrefix + "complete.json")
	if err != nil {
		t.Fatal(err)
	}
	restartRecord := recoveryRecord{Observation: restarted}
	if e := commitRecovery(f, restartRecord, hashBytes(restartReview), check); e != nil {
		t.Fatal("fresh restart continuation rejected", e)
	}
	if e := commitRecovery(f, restartRecord, hashBytes(restartReview), check); e == nil {
		t.Fatal("restart receipt replay accepted")
	}
	// A second full pre-enable restart must extend all previously
	// completed restart observations and the original writer history.
	second := restarted
	second.PlanSHA256 = h("9")
	second.Generation.PassthroughGeneration = h("8")
	second.Generation.Namespace, second.Generation.NamespaceInode = "net:[33]", 33
	second.Generation.PIDs, second.Generation.Starts = [3]int{31, 32, 33}, [3]uint64{31, 32, 33}
	if e := validateGatewayRestartHistory(f, second, exclusionJSON(released)); e != nil {
		t.Fatal("new full epoch did not preserve prior signed continuation", e)
	}
	partial := second
	partial.Generation.PIDs[0], partial.Generation.Starts[0] = restarted.Generation.PIDs[0], restarted.Generation.Starts[0]
	if e := validateGatewayRestartHistory(f, partial, exclusionJSON(released)); e == nil {
		t.Fatal("partial restart after completed restart accepted")
	}
	// Backward audit replay and tampering with the earlier terminal
	// continuation are refused after a newer generation has been observed.
	if e := validateGatewayRestartHistory(f, second, exclusionJSON(w)); e == nil {
		t.Fatal("prior release audit prefix rollback accepted")
	}
	if e := f.root.WriteFile(restarted.reviewPrefix()+"review.sig", make([]byte, 64), 0600); e != nil {
		t.Fatal(e)
	}
	if e := validateGatewayRestartHistory(f, second, nil); e == nil {
		t.Fatal("tampered historical route signature accepted")
	}
	if e := f.root.WriteFile(restarted.reviewPrefix()+"review.sig", restartSig, 0600); e != nil {
		t.Fatal(e)
	}
	if e := f.root.Remove(restarted.prefix() + "-complete.json"); e != nil {
		t.Fatal(e)
	}
	if e := validateGatewayRestartHistory(f, second, nil); e == nil {
		t.Fatal("new generation skipped pending earlier continuation")
	}
	if e := f.create(restarted.prefix()+"-complete.json", recoveryCompletion{restartRecord.digest(), hashBytes(restartReview)}); e != nil {
		t.Fatal(e)
	}
	afterBytes, err := f.root.ReadFile(successorRecoveryPrefix + "complete.json")
	if err != nil || string(before) != string(afterBytes) {
		t.Fatal("historical completion was changed")
	}
	changed := o
	changed.GatewaySuccessorSHA256 = h("f")
	if _, _, err := enrolledApproval(f, changed); err == nil {
		t.Fatal("wrong recovered receipt accepted")
	}
	bad := completed
	bad.RecoverySHA256 = h("7")
	ev.Receipt = exclusionJSON(bad)
	ev.ReceiptSHA256 = bad.digest()
	if _, _, e := SignGatewaySuccessorRelease(key, exclusionJSON(ev)); e == nil {
		t.Fatal("arbitrary receipt signed")
	}
	if e := f.create(successorPrefix+"1-ack.json", gatewaySuccessorEffect{intentPin, start}); e != nil {
		t.Fatal(e)
	}
	if _, _, e := pendingGatewaySuccessor(f, p); e == nil {
		t.Fatal("fabricated acknowledgment accepted")
	}
}

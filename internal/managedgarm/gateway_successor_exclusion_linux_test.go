//go:build linux

package managedgarm

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func lockReviewFixture(t *testing.T, expired bool) (GatewaySuccessorPlan, gatewaySuccessorObservation, admission.PilotWriterObservation, ed25519.PrivateKey) {
	t.Helper()
	p, o, w := successorFixture(t)
	h := func(c string) string { return strings.Repeat(c, 64) }
	r := gatewaySuccessorObservation{Version: "managed-gateway-successor/v1", PlanSHA256: p.digest(), Original: o, Candidate: p.Candidate, CandidateDefinitionSHA256: h("1"), OriginalDefinitionSHA256: h("2"), FullDefinitionSHA256: h("3"), ExecutableSHA256: p.ExecutableSHA256, HistoricalReceiptSHA256: h("4"), HistoricalIntentSHA256: h("5"), StockOnlyFirewallSHA256: h("6")}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	lock := &admission.GatewaySuccessorExclusion{GatewaySuccessorExclusionRequest: admission.GatewaySuccessorExclusionRequest{
		OperationID: h("8"), PlanSHA256: p.digest(), LineageID: w.Status.LineageID, AuthorityID: w.Status.AuthorityID, ControllerID: w.Status.ControllerID, QualificationID: w.Status.QualificationID, ActivationSHA256: w.Prospective.ActivationSHA256, PauseOperationSHA256: w.Prospective.PauseOperationSHA256, ReviewKeySHA256: admission.GatewaySuccessorReviewKeySHA256(pub), Generation: w.Status.Generation, PauseOperationSequence: w.Prospective.PauseOperationSequence, HeldUntil: w.ObservedAt.Add(20 * time.Minute),
	}, LockID: h("9"), ReviewPublicKey: hex.EncodeToString(pub), AcquiredAt: w.ObservedAt.Add(-time.Second), AuditSequence: 41}
	if expired {
		lock.AcquiredAt = w.ObservedAt.Add(-20 * time.Minute)
		lock.HeldUntil = w.ObservedAt.Add(-time.Minute)
	}
	w.Status.AuditSequence, w.Prospective.AuditSequence = 41, 41
	w.Status.GatewaySuccessorExclusion, w.Prospective.GatewaySuccessorExclusion = lock, lock
	history := []admission.GatewaySuccessorExclusionEpoch{{Lock: *lock}}
	w.Status.GatewaySuccessorExclusionHistory, w.Prospective.GatewaySuccessorExclusionHistory = history, history
	w.Prospective.AuditSuffix = []admission.ProspectivePilotAudit{{Sequence: 41, Kind: admission.GatewaySuccessorExclusionAcquiredAudit, LockID: lock.LockID}}
	if !w.Prospective.ValidAuditSuffix() {
		t.Fatal("invalid fixture suffix")
	}
	if !pausedWriterMatches(w, r.Original) {
		t.Fatal("invalid fixture paused match")
	}
	if _, err := checkPilotWriter(exclusionJSON(w), r.Original, time.Now().UTC()); err != nil {
		t.Fatal("invalid fixture canonical proof")
	}
	return p, r, w, key
}

func exclusionJSON(v any) []byte { raw, _ := json.Marshal(v); return raw }

func TestGatewayExclusionReviewExactBindingAndLegacySeparation(t *testing.T) {
	_, r, w, key := lockReviewFixture(t, false)
	raw, sig, err := SignGatewaySuccessorExclusionReview(key, exclusionJSON(r), exclusionJSON(w))
	if err != nil || !ed25519.Verify(key.Public().(ed25519.PublicKey), raw, sig) {
		t.Fatal("exact lock review failed", err)
	}
	var review gatewaySuccessorReview
	if json.Unmarshal(raw, &review) != nil || !reflect.DeepEqual(review.Exclusion, w.Prospective.GatewaySuccessorExclusion) || review.Custody != (gatewaySuccessorCustody{}) {
		t.Fatal("mixed custody assertion")
	}
	custody := gatewaySuccessorCustody{WriterSHA256: hashBytes(exclusionJSON(w)), NoConcurrentWriterOperations: true, HeldUntil: w.ObservedAt.Add(15 * time.Minute)}
	if _, _, err = SignGatewaySuccessorReview(key, exclusionJSON(r), exclusionJSON(w), exclusionJSON(custody)); err == nil {
		t.Fatal("legacy accepts lock proof")
	}
	for _, mutate := range []func(*admission.PilotWriterObservation){
		func(w *admission.PilotWriterObservation) { w.Status.GatewaySuccessorExclusion = nil },
		func(w *admission.PilotWriterObservation) {
			w.Prospective.GatewaySuccessorExclusion.PlanSHA256 = strings.Repeat("a", 64)
		},
		func(w *admission.PilotWriterObservation) { w.Prospective.GatewaySuccessorExclusion.Generation++ },
		func(w *admission.PilotWriterObservation) {
			w.Prospective.GatewaySuccessorExclusion.AuthorityID = strings.Repeat("b", 64)
		},
		func(w *admission.PilotWriterObservation) {
			w.Prospective.GatewaySuccessorExclusion.HeldUntil = w.ObservedAt.Add(time.Minute)
		},
		func(w *admission.PilotWriterObservation) {
			w.Prospective.AuditSuffix[0].LockID = strings.Repeat("a", 64)
		},
		func(w *admission.PilotWriterObservation) { w.Prospective.GatewaySuccessorExclusionHistory = nil },
	} {
		var q admission.PilotWriterObservation
		_ = json.Unmarshal(exclusionJSON(w), &q)
		mutate(&q)
		if _, _, err := SignGatewaySuccessorExclusionReview(key, exclusionJSON(r), exclusionJSON(q)); err == nil {
			t.Fatal("invalid lock accepted")
		}
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, _, err := SignGatewaySuccessorExclusionReview(other, exclusionJSON(r), exclusionJSON(w)); err == nil {
		t.Fatal("wrong reviewer accepted")
	}
}

func TestGatewayExclusionReviewExpiresAndPendingNeverReplays(t *testing.T) {
	_, r, w, key := lockReviewFixture(t, false)
	raw, sig, err := SignGatewaySuccessorExclusionReview(key, exclusionJSON(r), exclusionJSON(w))
	if err != nil {
		t.Fatal(err)
	}
	_, f := enrollmentFixture(t)
	der, _ := x509.MarshalPKIXPublicKey(key.Public())
	initial := initialControllerURLIntent{ReviewSHA256: r.Original.Initial, ReviewerSPKISHA256: hashBytes(der)}
	if err = f.create("initial-controller-urls-intent.json", initial); err != nil {
		t.Fatal(err)
	}
	for n, b := range map[string][]byte{successorPrefix + "review.json": raw, successorPrefix + "review.sig": sig, successorPrefix + "writer.json": exclusionJSON(w), "controller-url-review-public.pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})} {
		if err = f.root.WriteFile(n, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().UTC()
	if _, _, err = verifyGatewaySuccessorReview(f, r, at); err != nil {
		t.Fatal("initial verifier rejects", err)
	}
	// A separate fixture proves the stale still-valid effect review cannot
	// escape a permanent plan fence, even before its original expiry.
	_, aborted := enrollmentFixture(t)
	for _, name := range []string{successorPrefix + "review.json", successorPrefix + "review.sig", successorPrefix + "writer.json", "controller-url-review-public.pem", "initial-controller-urls-intent.json"} {
		b, e := f.root.ReadFile(name)
		if e != nil {
			t.Fatal(e)
		}
		if e = aborted.root.WriteFile(name, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := aborted.create(gatewaySuccessorAbortName(r.PlanSHA256), map[string]string{"test": "durable marker"}); e != nil {
		t.Fatal(e)
	}
	if _, _, e := verifyGatewaySuccessorReview(aborted, r, at); e == nil {
		t.Fatal("still-valid stale review escaped permanent fence")
	}
	n := 0
	steps := [2]restartStep{{strings.Repeat("a", 64), "stop"}, {strings.Repeat("b", 64), "start"}}
	check := func(int) error { _, _, err := verifyGatewaySuccessorReview(f, r, at); return err }
	effect := func(context.Context, restartStep) error { n++; at = w.ObservedAt.Add(15 * time.Minute); return nil }
	if err = performGatewaySteps(context.Background(), f, strings.Repeat("c", 64), steps, check, effect, check); err == nil || n != 1 {
		t.Fatal("expiry allowed continuation")
	}
	if noSuccessorAttempt(f) {
		t.Fatal("ambiguous pending effect treated as safe abort")
	}
	if err = performGatewaySteps(context.Background(), f, strings.Repeat("c", 64), steps, check, effect, check); err == nil || n != 1 {
		t.Fatal("uncertain effect retried")
	}
}

func TestGatewayExclusionExpiredAbortWithoutEffectReviewAndRelease(t *testing.T) {
	p, r, w, key := lockReviewFixture(t, true)
	if _, _, err := SignGatewaySuccessorExclusionReview(key, exclusionJSON(r), exclusionJSON(w)); err == nil {
		t.Fatal("expired lock allowed effect")
	}
	// No prior effect review, relay or daemon is required to authorize a
	// native abort. Its actual irreversible marker is separately checked.
	raw, sig, err := SignGatewaySuccessorAbort(key, exclusionJSON(p), exclusionJSON(w))
	if err != nil {
		t.Fatal("expired lock could not authorize abort", err)
	}
	var auth gatewaySuccessorAbortAuthorization
	if json.Unmarshal(raw, &auth) != nil {
		t.Fatal("bad abort")
	}
	receipt := gatewaySuccessorAbortReceipt{Authorization: auth, AuthorizationSHA256: hashBytes(raw), AbortedAt: auth.IssuedAt.Add(time.Nanosecond)}
	receiptRaw := exclusionJSON(receipt)
	ev := gatewaySuccessorTerminalEvidence{Version: terminalVersion, PlanSHA256: p.digest(), Outcome: "aborted-before-intent", ReceiptSHA256: hashBytes(receiptRaw), Lock: auth.Lock, ObservedAt: time.Now().UTC(), Receipt: receiptRaw, Review: raw, ReviewSignature: sig}
	rel, signature, err := SignGatewaySuccessorRelease(key, exclusionJSON(ev))
	if err != nil {
		t.Fatal("signed independently verified abort release failed", err)
	}
	var released admission.GatewaySuccessorExclusionRelease
	_ = json.Unmarshal(rel, &released)
	record := admission.GatewaySuccessorExclusionReleaseRecord{GatewaySuccessorExclusionRelease: released, Signature: hex.EncodeToString(signature), ReleasedAt: released.IssuedAt, AuditSequence: auth.Lock.AuditSequence + 1}
	if !admission.ValidateGatewaySuccessorExclusionRelease(auth.Lock, record) {
		t.Fatal("writer rejected exact signer receipt")
	}
	for _, mutate := range []func(*gatewaySuccessorTerminalEvidence){
		func(e *gatewaySuccessorTerminalEvidence) { e.Receipt = nil },
		func(e *gatewaySuccessorTerminalEvidence) { e.ReceiptSHA256 = strings.Repeat("a", 64) },
		func(e *gatewaySuccessorTerminalEvidence) { e.PlanSHA256 = strings.Repeat("b", 64) },
		func(e *gatewaySuccessorTerminalEvidence) { e.Outcome = "completed" },
		func(e *gatewaySuccessorTerminalEvidence) { e.ReviewSignature = nil },
		func(e *gatewaySuccessorTerminalEvidence) { e.Lock.HeldUntil = time.Now().Add(time.Hour) },
	} {
		q := ev
		mutate(&q)
		if _, _, err := SignGatewaySuccessorRelease(key, exclusionJSON(q)); err == nil {
			t.Fatal("invalid terminal evidence signed")
		}
	}
	_, f := enrollmentFixture(t)
	if !noSuccessorAttempt(f) {
		t.Fatal("unexpected old attempt")
	}
	if err = f.create(gatewaySuccessorAbortName(p.digest()), receipt); err != nil {
		t.Fatal(err)
	}
	if _, err = f.root.Lstat(gatewaySuccessorAbortName(p.digest())); err != nil {
		t.Fatal("abort fence absent")
	}
	if err = f.create(gatewaySuccessorAbortName(p.digest()), receipt); err == nil {
		t.Fatal("abort marker overwritten")
	}
	if _, err = f.root.Lstat(gatewaySuccessorAbortName(strings.Repeat("f", 64))); !os.IsNotExist(err) {
		t.Fatal("unrelated fresh plan fenced")
	}
}

func TestGatewayExclusionTerminalCompletedReceiptAndReleaseBinding(t *testing.T) {
	p, r, w, key := lockReviewFixture(t, true)
	lock := w.Prospective.GatewaySuccessorExclusion
	h := func(c string) string { return strings.Repeat(c, 64) }
	g := initialControllerURLGeneration{StockID: p.Candidate.GarmID, ControllerUUID: w.Status.ControllerID, BootID: "55555555-5555-4555-8555-555555555555", Namespace: "net:[1]", NamespaceInode: 1, NamespaceDev: 1, NetworkID: h("a"), PassthroughGeneration: h("b"), PIDs: [3]int{10, 11, 12}, Starts: [3]uint64{10, 11, 12}}
	r.Original.Generation = g
	after := g
	after.PassthroughGeneration = h("c")
	after.PIDs[1] = 13
	after.Starts[1] = 13
	review := gatewaySuccessorReview{Observation: r, WriterSHA256: h("1"), WriterAuditSequence: 41, Exclusion: lock, WriterObservedAt: lock.AcquiredAt, IssuedAt: lock.AcquiredAt.Add(time.Minute), ExpiresAt: lock.AcquiredAt.Add(15 * time.Minute)}
	// Historical fixture: an independently signed review and native
	// completion were produced before expiry; release is signed only now.
	signed := exclusionJSON(review)
	receipt := gatewaySuccessorReceipt{Plan: p, Observation: r, ReviewSHA256: hashBytes(signed), Generation: after, CompletedAt: review.IssuedAt.Add(time.Minute)}
	b := exclusionJSON(receipt)
	ev := gatewaySuccessorTerminalEvidence{Version: terminalVersion, PlanSHA256: p.digest(), Outcome: "completed", ReceiptSHA256: hashBytes(b), Lock: *lock, ObservedAt: time.Now().UTC(), Receipt: b, Review: signed, ReviewSignature: ed25519.Sign(key, signed)}
	raw, sig, err := SignGatewaySuccessorRelease(key, exclusionJSON(ev))
	if err != nil {
		t.Fatal("valid exact native completion refused", err)
	}
	var req admission.GatewaySuccessorExclusionRelease
	_ = json.Unmarshal(raw, &req)
	record := admission.GatewaySuccessorExclusionReleaseRecord{GatewaySuccessorExclusionRelease: req, Signature: hex.EncodeToString(sig), ReleasedAt: req.IssuedAt, AuditSequence: lock.AuditSequence + 1}
	if !admission.ValidateGatewaySuccessorExclusionRelease(*lock, record) {
		t.Fatal("writer rejected completion release")
	}
	invalid := []func(*gatewaySuccessorReceipt){
		func(r *gatewaySuccessorReceipt) { r.ReviewSHA256 = h("7") },
		func(r *gatewaySuccessorReceipt) { r.Plan.Candidate.ControllerID = h("0") },
		func(r *gatewaySuccessorReceipt) { r.Generation.PIDs[0]++ },
		func(r *gatewaySuccessorReceipt) { r.CompletedAt = review.ExpiresAt },
	}
	for _, mutate := range invalid {
		q := receipt
		mutate(&q)
		e := ev
		e.Receipt = exclusionJSON(q)
		e.ReceiptSHA256 = hashBytes(e.Receipt)
		if _, _, err := SignGatewaySuccessorRelease(key, exclusionJSON(e)); err == nil {
			t.Fatal("mismatching native completion accepted")
		}
	}
}

func TestGatewayExclusionReacquisitionRequiresRetainedPriorAbortFence(t *testing.T) {
	p, _, w, key := lockReviewFixture(t, true)
	raw, sig, err := SignGatewaySuccessorAbort(key, exclusionJSON(p), exclusionJSON(w))
	if err != nil {
		t.Fatal(err)
	}
	var auth gatewaySuccessorAbortAuthorization
	_ = json.Unmarshal(raw, &auth)
	receipt := gatewaySuccessorAbortReceipt{Authorization: auth, AuthorizationSHA256: hashBytes(raw), AbortedAt: auth.IssuedAt.Add(time.Nanosecond)}
	b := exclusionJSON(receipt)
	ev := gatewaySuccessorTerminalEvidence{Version: terminalVersion, PlanSHA256: p.digest(), Outcome: "aborted-before-intent", ReceiptSHA256: hashBytes(b), Lock: auth.Lock, ObservedAt: time.Now().UTC(), Receipt: b, Review: raw, ReviewSignature: sig}
	rel, rsig, err := SignGatewaySuccessorRelease(key, exclusionJSON(ev))
	if err != nil {
		t.Fatal(err)
	}
	var req admission.GatewaySuccessorExclusionRelease
	_ = json.Unmarshal(rel, &req)
	release := &admission.GatewaySuccessorExclusionReleaseRecord{GatewaySuccessorExclusionRelease: req, Signature: hex.EncodeToString(rsig), ReleasedAt: req.IssuedAt, AuditSequence: auth.Lock.AuditSequence + 1}
	// A distinct later epoch's existing signed WAL proof and audit suffix
	// are separately checked by admission.ValidAuditSuffix; the E helper
	// additionally demands the actual immutable marker for the prior epoch.
	next := auth.Lock
	next.PlanSHA256 = strings.Repeat("a", 64)
	next.LockID = strings.Repeat("b", 64)
	w.Prospective.GatewaySuccessorExclusionHistory = []admission.GatewaySuccessorExclusionEpoch{{Lock: auth.Lock, Release: release}, {Lock: next}}
	proof := exclusionJSON(w)
	_, f := enrollmentFixture(t)
	pub := key.Public().(ed25519.PublicKey)
	if verifyRetainedAbortHistory(f, proof, pub) {
		t.Fatal("missing native prior fence accepted")
	}
	if err = f.create(gatewaySuccessorAbortName(p.digest()), receipt); err != nil {
		t.Fatal(err)
	}
	prefix := successorPrefix + "abort-" + p.digest() + "-"
	if err = f.root.WriteFile(prefix+"review.json", raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = f.root.WriteFile(prefix+"review.sig", sig, 0600); err != nil {
		t.Fatal(err)
	}
	if !verifyRetainedAbortHistory(f, proof, pub) {
		t.Fatal("retained exact signed prior marker rejected")
	}
	release.ReceiptSHA256 = strings.Repeat("b", 64)
	if verifyRetainedAbortHistory(f, exclusionJSON(w), pub) {
		t.Fatal("changed prior abort receipt accepted")
	}
}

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
	r.Original.Generation = g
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
	if e := f.create("initial-controller-urls-intent.json", initialControllerURLIntent{ReviewSHA256: r.Original.Initial, ReviewerSPKISHA256: hashBytes(der)}); e != nil {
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
	if _, _, e := historicalGatewaySuccessorReview(f, intent); e != nil {
		t.Fatal("historical original signature refused", e)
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

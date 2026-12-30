//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"reflect"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

const abortVersion = "managed-gateway-successor-abort/v1"
const terminalVersion = "managed-gateway-successor-terminal/v1"

type gatewaySuccessorAbortAuthorization struct {
	Version, PlanSHA256, WriterSHA256 string
	Lock                              admission.GatewaySuccessorExclusion
	IssuedAt, ExpiresAt               time.Time
}

type gatewaySuccessorAbortReceipt struct {
	Authorization       gatewaySuccessorAbortAuthorization
	AuthorizationSHA256 string
	AbortedAt           time.Time
}

type gatewaySuccessorTerminalEvidence struct {
	Version, PlanSHA256, Outcome, ReceiptSHA256 string
	Lock                                        admission.GatewaySuccessorExclusion
	ObservedAt                                  time.Time
	Receipt, Review                             json.RawMessage
	ReviewSignature                             []byte
}

// Fence the entire plan, rather than just one operation ID: no old or
// newly-signed review (including legacy custody) may ever effect that plan.
func gatewaySuccessorAbortName(plan string) string {
	return successorPrefix + "aborted-" + plan + ".json"
}

// Every prior aborted epoch must retain its own permanent E fence. The
// independently signed writer release alone is not proof that the marker
// remains on this original supervisor. Verify its exact immutable receipt and
// retained authorization signature against the original trust anchor.
func verifyRetainedAbortHistory(f *bootstrapFiles, raw []byte, pub ed25519.PublicKey) bool {
	var w admission.PilotWriterObservation
	if gatewayrpc.Decode(bytes.NewReader(raw), &w) != nil || w.Prospective == nil {
		return false
	}
	history := w.Prospective.GatewaySuccessorExclusionHistory
	if len(history) == 0 {
		return false
	}
	for _, epoch := range history[:len(history)-1] {
		if epoch.Release == nil || epoch.Release.Outcome != "aborted-before-intent" || !digest.MatchString(epoch.Lock.PlanSHA256) {
			return false
		}
		receiptRaw, _, err := providerFile(f.root, gatewaySuccessorAbortName(epoch.Lock.PlanSHA256), 16384, f.uid, false)
		if err != nil || hashBytes(receiptRaw) != epoch.Release.ReceiptSHA256 {
			return false
		}
		var receipt gatewaySuccessorAbortReceipt
		if gatewayrpc.Decode(bytes.NewReader(receiptRaw), &receipt) != nil || !reflect.DeepEqual(receipt.Authorization.Lock, epoch.Lock) || receipt.Authorization.PlanSHA256 != epoch.Lock.PlanSHA256 ||
			receipt.Authorization.Version != abortVersion || receipt.AbortedAt.Before(receipt.Authorization.IssuedAt) || !receipt.AbortedAt.Before(receipt.Authorization.ExpiresAt) || receipt.AbortedAt.After(epoch.Release.IssuedAt) {
			return false
		}
		prefix := successorPrefix + "abort-" + epoch.Lock.PlanSHA256 + "-"
		reviewRaw, _, err := providerFile(f.root, prefix+"review.json", 16384, f.uid, false)
		sig, _, se := providerFile(f.root, prefix+"review.sig", ed25519.SignatureSize, f.uid, false)
		var review gatewaySuccessorAbortAuthorization
		if err != nil || se != nil || hashBytes(reviewRaw) != receipt.AuthorizationSHA256 || !ed25519.Verify(pub, reviewRaw, sig) ||
			gatewayrpc.Decode(bytes.NewReader(reviewRaw), &review) != nil || !reflect.DeepEqual(review, receipt.Authorization) {
			return false
		}
	}
	return true
}

func noSuccessorAttempt(f *bootstrapFiles) bool {
	for _, suffix := range []string{"intent.json", "0-pending.json", "0-ack.json", "1-pending.json", "1-ack.json", "complete.json", "recovery-complete.json"} {
		if _, err := f.root.Lstat(successorPrefix + suffix); !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

func readSuccessorReviewer(f *bootstrapFiles) (ed25519.PublicKey, initialControllerURLIntent, error) {
	var initial initialControllerURLIntent
	pub, _, err := providerFile(f.root, "controller-url-review-public.pem", 4096, f.uid, false)
	if err != nil || f.read("initial-controller-urls-intent.json", &initial) != nil {
		return nil, initial, ErrBoundary
	}
	block, rest := pem.Decode(pub)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || hashBytes(block.Bytes) != initial.ReviewerSPKISHA256 {
		return nil, initial, ErrBoundary
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, initial, ErrBoundary
	}
	return key, initial, nil
}

// For an abort no live relay or complete successor observation is necessary:
// the independent signer checks the exact plan+authenticated original writer
// proof and the supervisor derives the original pool identities from immutable
// enrollment records. The native marker only fences an uneffected plan.
func abortObservation(p GatewaySuccessorPlan, pair poolPair) (gatewaySuccessorObservation, error) {
	if !p.valid() {
		return gatewaySuccessorObservation{}, ErrBoundary
	}
	pin, err := p.Original.PausedWriter.validate(pair, p.Original.LineageID)
	if err != nil {
		return gatewaySuccessorObservation{}, ErrBoundary
	}
	binding, _ := json.Marshal(p.Original.PausedWriter)
	return gatewaySuccessorObservation{PlanSHA256: p.digest(), Original: enrolledObservation{
		Generation: initialControllerURLGeneration{ControllerUUID: p.Original.Original.Enrollment.ControllerID},
		Pair:       pair, LineageID: p.Original.LineageID, PlanSHA256: p.digest(),
		PausedWriterSHA256: pin, PausedWriterBinding: string(binding),
	}}, nil
}

// Independent signer constructs the same pool order from actual original
// proof; the E supervisor verifies against the retained disabled-pool receipt.
func abortIndependentObservation(p GatewaySuccessorPlan, w admission.PilotWriterObservation) (gatewaySuccessorObservation, error) {
	if !p.valid() || w.Prospective == nil || len(w.Prospective.BirthScopes) != 2 {
		return gatewaySuccessorObservation{}, ErrBoundary
	}
	pair := poolPair{Binding: poolBinding{Repositories: p.Original.PausedWriter.Repositories}}
	for i, repo := range pair.Binding.Repositories {
		for _, b := range w.Prospective.BirthScopes {
			if b.RepositoryID == repo {
				pair.IDs[i] = b.PoolID
			}
		}
	}
	return abortObservation(p, pair)
}

// Abort signature is fresh and independent, even if the old lock window or
// relay has expired. The lock must still be durably active (no release).
func SignGatewaySuccessorAbort(key ed25519.PrivateKey, plan, writer []byte) ([]byte, []byte, error) {
	var p GatewaySuccessorPlan
	var w admission.PilotWriterObservation
	if len(key) != ed25519.PrivateKeySize || gatewayrpc.Decode(bytes.NewReader(plan), &p) != nil || gatewayrpc.Decode(bytes.NewReader(writer), &w) != nil {
		return nil, nil, ErrBoundary
	}
	o, err := abortIndependentObservation(p, w)
	if err != nil {
		return nil, nil, ErrBoundary
	}
	now := time.Now().UTC()
	a, err := checkPilotWriter(writer, o.Original, now)
	if err != nil {
		return nil, nil, ErrBoundary
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, nil, ErrBoundary
	}
	lock, err := checkedGatewaySuccessorExclusion(writer, o, hashBytes(der), now, time.Time{})
	if err != nil {
		return nil, nil, ErrBoundary
	}
	raw, err := json.Marshal(gatewaySuccessorAbortAuthorization{Version: abortVersion, PlanSHA256: p.digest(), WriterSHA256: a.WriterSHA256, Lock: *lock, IssuedAt: now, ExpiresAt: a.WriterObservedAt.Add(15 * time.Minute)})
	if err != nil {
		return nil, nil, ErrBoundary
	}
	return raw, ed25519.Sign(key, raw), nil
}

func readAbortAuthorization(f *bootstrapFiles, p GatewaySuccessorPlan) (gatewaySuccessorAbortAuthorization, string, error) {
	var auth gatewaySuccessorAbortAuthorization
	pub, initial, err := readSuccessorReviewer(f)
	if err != nil {
		return auth, "", ErrBoundary
	}
	prefix := successorPrefix + "abort-" + p.digest() + "-"
	raw, _, err := providerFile(f.root, prefix+"review.json", 16384, f.uid, false)
	sig, _, se := providerFile(f.root, prefix+"review.sig", ed25519.SignatureSize, f.uid, false)
	w, _, we := providerFile(f.root, prefix+"writer.json", 1<<20, f.uid, false)
	if err != nil || se != nil || we != nil || !ed25519.Verify(pub, raw, sig) ||
		gatewayrpc.Decode(bytes.NewReader(raw), &auth) != nil || auth.Version != abortVersion || auth.PlanSHA256 != p.digest() || auth.WriterSHA256 != hashBytes(w) {
		return auth, "", ErrBoundary
	}
	b, err := p.Original.Original.bind(f)
	if err != nil {
		return auth, "", ErrBoundary
	}
	pair, err := disabledPair(f, b)
	if err != nil {
		return auth, "", ErrBoundary
	}
	o, err := abortObservation(p, pair)
	if err != nil {
		return auth, "", ErrBoundary
	}
	a, err := checkPilotWriter(w, o.Original, auth.IssuedAt)
	if err != nil || !auth.ExpiresAt.Equal(a.WriterObservedAt.Add(15*time.Minute)) || !auth.IssuedAt.Before(auth.ExpiresAt) {
		return auth, "", ErrBoundary
	}
	lock, err := checkedGatewaySuccessorExclusion(w, o, initial.ReviewerSPKISHA256, auth.IssuedAt, time.Time{})
	if err != nil || !reflect.DeepEqual(lock, &auth.Lock) || !verifyRetainedAbortHistory(f, w, pub) {
		return auth, "", ErrBoundary
	}
	return auth, hashBytes(raw), nil
}

// AbortGatewaySuccessor is an owner-authorized, no-Docker-effect terminal
// operation. It shares the exact provider-transition lock held continuously
// by ReplaceGatewaySuccessor; it cannot race an effect or erase ambiguity.
func AbortGatewaySuccessor(ctx context.Context, p GatewaySuccessorPlan) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !p.valid() {
		return nil, ErrBoundary
	}
	spec := p.Original.Original.Enrollment.Boundary
	f, err := openBootstrapFiles(spec.AdminSecretDirectory, 0)
	if err != nil {
		return nil, ErrBoundary
	}
	defer f.root.Close()
	l, err := lockProviderTransition(f)
	if err != nil {
		return nil, ErrBoundary
	}
	defer l.Close()
	if !noSuccessorAttempt(f) || !noEnableEffects(f) || initialGatewayAbsent(spec) != nil {
		return nil, ErrBoundary
	}
	journal, _, err := gatewaySuccessorHistorical(f, p)
	if err != nil {
		return nil, ErrBoundary
	}
	// If the daemon is available, directly verify original retained
	// definitions and the never-started candidate without starting or
	// restoring anything. If absent, independent technical review must
	// inspect the retained stopped daemon state; the durable native journal
	// still proves no supervisor effect. Any other socket failure holds.
	if _, statErr := os.Lstat(spec.DockerSocket); statErr == nil {
		d, err := openRestartDocker(spec.DockerSocket)
		if err != nil {
			return nil, ErrBoundary
		}
		defer d.transport.CloseIdleConnections()
		for i, id := range []string{spec.GarmID, spec.ControllerID, spec.IngressID} {
			row, err := d.inspect(ctx, id)
			if err != nil || !matchesEnrolledDefinition(row, journal.Evidence.Definitions[i]) {
				return nil, ErrBoundary
			}
		}
		row, _, _, err := inspectGatewayDefinition(ctx, d, p, journal.Evidence.Definitions[1])
		if err != nil || row.State.Running || row.State.Pid != 0 || row.State.Status != "created" {
			return nil, ErrBoundary
		}
	} else if !os.IsNotExist(statErr) {
		return nil, ErrBoundary
	}
	auth, hash, err := readAbortAuthorization(f, p)
	now := time.Now().UTC()
	if err != nil || auth.IssuedAt.After(now) || !now.Before(auth.ExpiresAt) || ctx.Err() != nil {
		return nil, ErrBoundary
	}
	receipt := gatewaySuccessorAbortReceipt{Authorization: auth, AuthorizationSHA256: hash, AbortedAt: now}
	if f.create(gatewaySuccessorAbortName(p.digest()), receipt) != nil {
		return nil, ErrBoundary
	}
	return json.Marshal(receipt)
}

// InspectGatewaySuccessorTerminal exports a verified permanent terminal
// receipt, never an inference from missing or partial acknowledgments.
func InspectGatewaySuccessorTerminal(ctx context.Context, p GatewaySuccessorPlan) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !p.valid() {
		return nil, ErrBoundary
	}
	f, err := openBootstrapFiles(p.Original.Original.Enrollment.Boundary.AdminSecretDirectory, 0)
	if err != nil {
		return nil, ErrBoundary
	}
	defer f.root.Close()
	l, err := lockProviderTransition(f)
	if err != nil {
		return nil, ErrBoundary
	}
	defer l.Close()
	now := time.Now().UTC()
	out := gatewaySuccessorTerminalEvidence{Version: terminalVersion, PlanSHA256: p.digest(), ObservedAt: now}
	name := gatewaySuccessorAbortName(p.digest())
	var aborted gatewaySuccessorAbortReceipt
	if err = f.read(name, &aborted); err == nil {
		// A later, different plan may have succeeded. The earlier abort is
		// still irrevocable and its exact signed plan evidence is retained.
		auth, hash, err := readAbortAuthorization(f, p)
		if err != nil || hash != aborted.AuthorizationSHA256 || !reflect.DeepEqual(auth, aborted.Authorization) || aborted.AbortedAt.Before(auth.IssuedAt) || !aborted.AbortedAt.Before(auth.ExpiresAt) {
			return nil, ErrBoundary
		}
		b, _ := json.Marshal(aborted)
		out.Outcome, out.ReceiptSHA256, out.Lock = "aborted-before-intent", hashBytes(b), auth.Lock
		out.Receipt = b
		prefix := successorPrefix + "abort-" + p.digest() + "-"
		out.Review, _, err = providerFile(f.root, prefix+"review.json", 16384, f.uid, false)
		if err != nil {
			return nil, ErrBoundary
		}
		out.ReviewSignature, _, err = providerFile(f.root, prefix+"review.sig", ed25519.SignatureSize, f.uid, false)
		if err != nil {
			return nil, ErrBoundary
		}
	} else if !os.IsNotExist(err) {
		return nil, ErrBoundary
	} else {
		complete, readErr := readGatewaySuccessorCompletion(f)
		if readErr != nil || !reflect.DeepEqual(complete.Plan, p) {
			return nil, ErrBoundary
		}
		next := p.Original
		next.GatewaySuccessorSHA256 = complete.digest()
		if _, err := next.readSuccessor(f); err != nil {
			return nil, ErrBoundary
		}
		prefix := successorPrefix
		if complete.RecoverySHA256 != "" {
			prefix = successorRecoveryPrefix
			var recovery gatewaySuccessorRecoveryReview
			raw, _, e := providerFile(f.root, prefix+"review.json", 1<<20, f.uid, false)
			if e != nil || gatewayrpc.Decode(bytes.NewReader(raw), &recovery) != nil || recovery.Observation.OriginalReview.Exclusion == nil {
				return nil, ErrBoundary
			}
			out.Lock = *recovery.Observation.OriginalReview.Exclusion
		} else {
			review, _, e := verifyGatewaySuccessorReview(f, complete.Observation, complete.CompletedAt)
			if e != nil || review.Exclusion == nil {
				return nil, ErrBoundary
			}
			out.Lock = *review.Exclusion
		}
		out.Outcome, out.ReceiptSHA256 = "completed", complete.digest()
		out.Receipt, _ = json.Marshal(complete)
		out.Review, _, err = providerFile(f.root, prefix+"review.json", 1<<20, f.uid, false)
		if err != nil {
			return nil, ErrBoundary
		}
		out.ReviewSignature, _, err = providerFile(f.root, prefix+"review.sig", ed25519.SignatureSize, f.uid, false)
		if err != nil {
			return nil, ErrBoundary
		}

	}
	return json.Marshal(out)
}

// Verify exact canonical terminal bytes and the retained independent
// authorization signature. This is not a substitute for directly observing
// the native export on E; an attacker holding the root and reviewer keys is
// outside this operator-exclusion threat model.
func checkedTerminalEvidence(ev gatewaySuccessorTerminalEvidence, pub ed25519.PublicKey) bool {
	if hashBytes(ev.Receipt) != ev.ReceiptSHA256 || !ed25519.Verify(pub, ev.Review, ev.ReviewSignature) {
		return false
	}
	switch ev.Outcome {
	case "aborted-before-intent":
		var receipt gatewaySuccessorAbortReceipt
		var review gatewaySuccessorAbortAuthorization
		if gatewayrpc.Decode(bytes.NewReader(ev.Receipt), &receipt) != nil || gatewayrpc.Decode(bytes.NewReader(ev.Review), &review) != nil {
			return false
		}
		raw, _ := json.Marshal(receipt)
		return bytes.Equal(raw, ev.Receipt) && receipt.AuthorizationSHA256 == hashBytes(ev.Review) && reflect.DeepEqual(receipt.Authorization, review) &&
			review.Version == abortVersion && review.PlanSHA256 == ev.PlanSHA256 && reflect.DeepEqual(review.Lock, ev.Lock) &&
			!receipt.AbortedAt.Before(review.IssuedAt) && receipt.AbortedAt.Before(review.ExpiresAt) && !receipt.AbortedAt.After(ev.ObservedAt)
	case "completed":
		var receipt gatewaySuccessorReceipt
		if gatewayrpc.Decode(bytes.NewReader(ev.Receipt), &receipt) != nil {
			return false
		}
		raw, _ := json.Marshal(receipt)
		if !bytes.Equal(raw, ev.Receipt) || !receipt.Plan.valid() || receipt.Plan.digest() != ev.PlanSHA256 || receipt.Observation.PlanSHA256 != ev.PlanSHA256 || receipt.Observation.Candidate != receipt.Plan.Candidate || receipt.CompletedAt.After(ev.ObservedAt) || !sameRetainedStockAndIngress(receipt.Observation.Original.Generation, receipt.Generation) {
			return false
		}
		if receipt.RecoverySHA256 != "" {
			var recovery gatewaySuccessorRecoveryReview
			if gatewayrpc.Decode(bytes.NewReader(ev.Review), &recovery) != nil || hashBytes(ev.Review) != receipt.RecoverySHA256 || !validRecoveryObservation(recovery.Observation, pub) {
				return false
			}
			o := recovery.Observation
			intent := gatewaySuccessorReceipt{Plan: receipt.Plan, Observation: receipt.Observation, ReviewSHA256: receipt.ReviewSHA256}
			b, _ := json.Marshal(intent)
			return o.PlanSHA256 == ev.PlanSHA256 && o.IntentSHA256 == hashBytes(b) && o.OriginalReviewSHA256 == receipt.ReviewSHA256 && o.OriginalReview.Observation == receipt.Observation && o.Generation == receipt.Generation && reflect.DeepEqual(o.OriginalReview.Exclusion, &ev.Lock) &&
				recovery.WriterAuditSequence == o.OriginalReview.WriterAuditSequence && digest.MatchString(recovery.WriterSHA256) && !recovery.WriterObservedAt.Before(o.OriginalReview.WriterObservedAt) &&
				!recovery.WriterObservedAt.Before(o.CandidateStartedAt) && !recovery.WriterObservedAt.After(recovery.IssuedAt) && recovery.ExpiresAt.Equal(recovery.WriterObservedAt.Add(15*time.Minute)) &&
				!receipt.CompletedAt.Before(recovery.IssuedAt) && receipt.CompletedAt.Before(recovery.ExpiresAt)
		}
		var review gatewaySuccessorReview
		if gatewayrpc.Decode(bytes.NewReader(ev.Review), &review) != nil {
			return false
		}
		return receipt.ReviewSHA256 == hashBytes(ev.Review) && receipt.Observation == review.Observation && reflect.DeepEqual(review.Exclusion, &ev.Lock) && review.Custody == (gatewaySuccessorCustody{}) &&
			!receipt.CompletedAt.Before(review.IssuedAt) && receipt.CompletedAt.Before(review.ExpiresAt) && receipt.CompletedAt.Before(ev.Lock.HeldUntil)

	}
	return false
}

// SignGatewaySuccessorRelease signs only the native terminal evidence directly
// observed by the independent reviewer. The writer checks its immutable
// original trust pin, exact lock, signature and elapsed window before release.
func SignGatewaySuccessorRelease(key ed25519.PrivateKey, report []byte) ([]byte, []byte, error) {
	var ev gatewaySuccessorTerminalEvidence
	if len(key) != ed25519.PrivateKeySize || gatewayrpc.Decode(bytes.NewReader(report), &ev) != nil || ev.Version != terminalVersion ||
		ev.PlanSHA256 != ev.Lock.PlanSHA256 || !digest.MatchString(ev.ReceiptSHA256) ||
		(ev.Outcome != "completed" && ev.Outcome != "aborted-before-intent") {
		return nil, nil, ErrBoundary
	}
	now := time.Now().UTC()
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil || hashBytes(der) != ev.Lock.ReviewKeySHA256 || now.Before(ev.Lock.HeldUntil) || ev.ObservedAt.After(now) || now.Sub(ev.ObservedAt) > 15*time.Minute || ev.ObservedAt.Before(ev.Lock.HeldUntil) || !checkedTerminalEvidence(ev, key.Public().(ed25519.PublicKey)) {
		return nil, nil, ErrBoundary
	}
	r := admission.GatewaySuccessorExclusionRelease{LockID: ev.Lock.LockID, PlanSHA256: ev.PlanSHA256, LineageID: ev.Lock.LineageID, AuthorityID: ev.Lock.AuthorityID, ControllerID: ev.Lock.ControllerID, QualificationID: ev.Lock.QualificationID, OperationID: hashBytes([]byte("garm-successor-release/v1\x00" + ev.Lock.LockID + "\x00" + ev.ReceiptSHA256)), Outcome: ev.Outcome, EvidenceSHA256: hashBytes(report), ReceiptSHA256: ev.ReceiptSHA256, Generation: ev.Lock.Generation, AcquisitionSequence: ev.Lock.AuditSequence, IssuedAt: now}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, nil, ErrBoundary
	}
	signed := admission.GatewaySuccessorExclusionReleaseSigningBytes(r)
	return raw, ed25519.Sign(key, signed), nil
}

package managedgarm

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"reflect"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

type pilotApproval struct {
	Observation                 enrolledObservation
	WriterSHA256                string
	WriterObservedAt            time.Time
	WriterAuditSequence         int64  `json:",omitempty"`
	UpstreamTrustEvidenceSHA256 string `json:",omitempty"`
	UpstreamLeaseConfigSHA256   string `json:",omitempty"`
	UpstreamLeaseExpiresAt      string `json:",omitempty"`
}

func checkPilotWriter(raw []byte, o enrolledObservation, now time.Time) (pilotApproval, error) {
	var w admission.PilotWriterObservation
	var compact bytes.Buffer
	if decodeEnrolledWriter(raw, &w) != nil || json.Compact(&compact, raw) != nil {
		return pilotApproval{}, ErrBoundary
	}
	// Require the complete canonical exporter shape, including explicit zeros.
	canonical, err := json.Marshal(w)
	st := w.Status
	first, last, validRestart := restartReviewTimes(o, now)
	if !validRestart {
		return pilotApproval{}, ErrBoundary
	}
	if o.GatewaySuccessorRestartFromSHA256 != "" {
		if w.Prospective == nil || w.Prospective.GatewaySuccessorExclusionRelease == nil ||
			!w.Prospective.GatewaySuccessorExclusionRelease.ReleasedAt.Before(first) ||
			!w.ObservedAt.After(last) || !w.Prospective.ObservedAt.After(last) {
			return pilotApproval{}, ErrBoundary
		}
	}
	if err != nil || !bytes.Equal(canonical, compact.Bytes()) || !digest.MatchString(o.PlanSHA256) || !digest.MatchString(o.LineageID) || st.LineageID != o.LineageID || w.ObservedAt.After(now) || now.Sub(w.ObservedAt) > 15*time.Minute || st.PendingOperationCount != 0 || st.UnresolvedCreateCount != 0 || st.UnresolvedDispatchCount != 0 || st.UnresolvedRetirementCount != 0 || st.HeldChargeCount != 0 || st.ActiveGrantCount != 0 || st.HandoverPending || st.Fenced || st.PendingHandover != nil {
		return pilotApproval{}, ErrBoundary
	}
	if o.PausedWriterSHA256 != "" || o.PausedWriterBinding != "" {
		if !pausedWriterMatches(w, o) || w.Prospective.ObservedAt.After(now) || now.Sub(w.Prospective.ObservedAt) > 15*time.Minute {
			return pilotApproval{}, ErrBoundary
		}
	} else if w.Prospective != nil {
		return pilotApproval{}, ErrBoundary
	} else if o.Enable {
		if len(w.DormantPools) != 0 || st.State != "grants_paused" || !st.Activated || !st.GrantsPaused || st.Generation == 0 || st.ControllerID != o.Generation.ControllerUUID || len(st.GroupCharged) != 1 {
			return pilotApproval{}, ErrBoundary
		}
		for _, n := range st.GroupCharged {
			if n != 0 {
				return pilotApproval{}, ErrBoundary
			}
		}
	} else {
		a, b := o.Pair.IDs[0], o.Pair.IDs[1]
		if a > b {
			a, b = b, a
		}
		if !stockUUID(a) || !stockUUID(b) || a == b || len(w.DormantPools) != 2 || w.DormantPools[0] != a || w.DormantPools[1] != b || st.State != "dormant" || st.Activated || st.Generation != 0 || st.ControllerID != "" {
			return pilotApproval{}, ErrBoundary
		}
	}
	approval := pilotApproval{Observation: o, WriterSHA256: hashBytes(raw), WriterObservedAt: w.ObservedAt}
	if w.Prospective != nil {
		p := w.Prospective
		if !reflect.DeepEqual(st.GatewaySuccessorExclusionHistory, p.GatewaySuccessorExclusionHistory) || !reflect.DeepEqual(st.GatewaySuccessorExclusion, p.GatewaySuccessorExclusion) || !reflect.DeepEqual(st.GatewaySuccessorExclusionRelease, p.GatewaySuccessorExclusionRelease) {
			return pilotApproval{}, ErrBoundary
		}
		approval.WriterAuditSequence = p.AuditSequence
	} else if len(st.GatewaySuccessorExclusionHistory) != 0 || st.GatewaySuccessorExclusion != nil || st.GatewaySuccessorExclusionRelease != nil {
		return pilotApproval{}, ErrBoundary
	}
	return approval, nil
}

// No ordinary enrolled route may advance while the native successor lock is
// held. After an aborted plan, admission remains paused and only a separately
// acquired successor epoch may advance. Completed release must bind the actual
// successor receipt; the supervisor additionally checks the prior signed lock.
func enrolledWriterExclusionAllowed(raw []byte, o enrolledObservation) bool {
	var w admission.PilotWriterObservation
	if decodeEnrolledWriter(raw, &w) != nil {
		return false
	}
	if w.Prospective == nil || len(w.Prospective.GatewaySuccessorExclusionHistory) == 0 {
		return o.GatewaySuccessorRestartFromSHA256 == ""
	}
	r := w.Prospective.GatewaySuccessorExclusionRelease
	return r != nil && r.Outcome == "completed" && o.GatewaySuccessorSHA256 != "" && r.ReceiptSHA256 == o.GatewaySuccessorSHA256
}

// SignEnrolledReview is isolated reviewer code. The reviewer receives the
// status directly from independent ledger custody, never through stock.
func SignEnrolledReview(key ed25519.PrivateKey, report, writer []byte, evidence map[string][]byte, original, signature []byte, upstream ...[]byte) ([]byte, []byte, error) {
	var o enrolledObservation
	if gatewayrpc.Decode(bytes.NewReader(report), &o) != nil {
		return nil, nil, ErrBoundary
	}
	approval, err := checkPilotWriter(writer, o, time.Now().UTC())
	if err != nil || !enrolledWriterExclusionAllowed(writer, o) || !restartRouteEvidenceAfterStart(o, evidence, time.Now().UTC()) {
		return nil, nil, ErrBoundary
	}
	var trust, trustSig []byte
	if len(upstream) != 0 && len(upstream) != 2 {
		return nil, nil, ErrBoundary
	}
	if len(upstream) == 2 {
		trust, trustSig = upstream[0], upstream[1]
	}
	deadline, err := applyPostTerminalUpstreamApproval(&approval, trust, trustSig, writer, time.Now().UTC())
	if err != nil {
		return nil, nil, ErrBoundary
	}
	route, _ := json.Marshal(map[string]any{"generation": o.Generation, "initial_review_sha256": o.Initial})
	raw, _, _, err := SignOfflineRouteReview(key, route, evidence, nil, nil, original, signature)
	var current initialCurrentControllerRouteReview
	if err != nil || json.Unmarshal(raw, &current) != nil {
		return nil, nil, ErrBoundary
	}
	current.Pilot = &approval
	current.ExpiresAt = deadline
	if !current.ExpiresAt.After(current.IssuedAt) {
		return nil, nil, ErrBoundary
	}
	raw, err = json.Marshal(current)
	if err != nil {
		return nil, nil, ErrBoundary
	}
	return raw, ed25519.Sign(key, raw), nil
}

func (o enrolledObservation) reviewPrefix() string { return "pilot-" + o.PlanSHA256 + "-" }

// Exact historical suffix extension, not merely a larger audit number.
// The previous bytes were committed under the original reviewer signature.
func prospectiveAuditExtends(oldRaw, newRaw []byte) bool {
	var old, next admission.PilotWriterObservation
	if decodeEnrolledWriter(oldRaw, &old) != nil || decodeEnrolledWriter(newRaw, &next) != nil || old.Prospective == nil || next.Prospective == nil {
		return false
	}
	a, b := old.Prospective, next.Prospective
	if !a.ValidAuditSuffix() || !b.ValidAuditSuffix() || a.PauseOperationSequence != b.PauseOperationSequence || a.OpenReconciliationAtPauseSequence != b.OpenReconciliationAtPauseSequence || a.PauseOperationSHA256 != b.PauseOperationSHA256 || b.AuditSequence < a.AuditSequence || len(b.AuditSuffix) < len(a.AuditSuffix) {
		return false
	}
	if a.PostTerminalRenewal == nil && b.PostTerminalRenewal == nil {
		if a.ActivationSHA256 != b.ActivationSHA256 {
			return false
		}
	} else if a.PostTerminalRenewal != nil {
		if b.PostTerminalRenewal == nil || a.PostTerminalRenewal.Digest() != b.PostTerminalRenewal.Digest() || a.ActivationSHA256 != b.ActivationSHA256 {
			return false
		}
	} else {
		predecessor := b.PostTerminalRenewal.Plan.PostTerminal
		if predecessor == nil || predecessor.ActivationSHA256 != a.ActivationSHA256 || predecessor.AuthorityID != a.AuthorityID || predecessor.Generation != a.Generation || predecessor.AuditSequence < a.AuditSequence || len(predecessor.AuditSuffix) < len(a.AuditSuffix) {
			return false
		}
		for i, event := range a.AuditSuffix {
			if predecessor.AuditSuffix[i] != event {
				return false
			}
		}
	}

	if len(b.GatewaySuccessorExclusionHistory) < len(a.GatewaySuccessorExclusionHistory) {
		return false
	}
	for i, epoch := range a.GatewaySuccessorExclusionHistory {
		next := b.GatewaySuccessorExclusionHistory[i]
		if !reflect.DeepEqual(epoch.Lock, next.Lock) || (epoch.Release != nil && !reflect.DeepEqual(epoch.Release, next.Release)) {
			return false
		}
	}
	for i, event := range a.AuditSuffix {
		if event != b.AuditSuffix[i] {
			return false
		}
	}
	return true
}
func enrolledApproval(f *bootstrapFiles, o enrolledObservation) (string, time.Time, error) {
	var intent initialControllerURLIntent
	if f.read("initial-controller-urls-intent.json", &intent) != nil || o.Initial != intent.ReviewSHA256 {
		return "", time.Time{}, ErrBoundary
	}
	raw, _, err := providerFile(f.root, o.reviewPrefix()+"review.json", 16384, f.uid, false)
	if err != nil {
		return "", time.Time{}, ErrBoundary
	}
	end, err := currentReviewDeadline(f, intent, intent.Review, o.Generation, raw, &o)
	if err != nil {
		return "", time.Time{}, ErrBoundary
	}
	if o.GatewaySuccessorSHA256 != "" {
		var current initialCurrentControllerRouteReview
		var prior gatewaySuccessorReview
		receipt, receiptErr := readGatewaySuccessorCompletion(f)
		if gatewayrpc.Decode(bytes.NewReader(raw), &current) != nil || current.Pilot == nil || receiptErr != nil || receipt.digest() != o.GatewaySuccessorSHA256 {
			return "", time.Time{}, ErrBoundary
		}
		before, _, e := providerFile(f.root, successorPrefix+"review.json", 1<<20, f.uid, false)
		if e != nil || hashBytes(before) != receipt.ReviewSHA256 || gatewayrpc.Decode(bytes.NewReader(before), &prior) != nil || current.Pilot.WriterAuditSequence < prior.WriterAuditSequence {
			return "", time.Time{}, ErrBoundary
		}
		oldWriter, _, e := providerFile(f.root, successorPrefix+"writer.json", 1<<20, f.uid, false)
		newWriter, _, ne := providerFile(f.root, o.reviewPrefix()+"writer.json", postTerminalWriterLimit(o), f.uid, false)
		if e != nil || ne != nil || hashBytes(oldWriter) != prior.WriterSHA256 || hashBytes(newWriter) != current.Pilot.WriterSHA256 || !prospectiveAuditExtends(oldWriter, newWriter) {
			return "", time.Time{}, ErrBoundary
		}
		if o.GatewaySuccessorRestartFromSHA256 != "" &&
			(prior.Exclusion == nil || o.GatewaySuccessorRestartFromSHA256 != receipt.Generation.PassthroughGeneration ||
				!freshRestartForObservation(receipt.Generation, o) || !postTerminalHistoricalPeersAbsent(receipt.Generation, o) || validateGatewayRestartHistory(f, o, newWriter, current.Pilot) != nil) {
			return "", time.Time{}, ErrBoundary
		}
		if prior.Exclusion != nil {
			var currentWriter admission.PilotWriterObservation
			if decodeEnrolledWriter(newWriter, &currentWriter) != nil || currentWriter.Prospective == nil ||
				!reflect.DeepEqual(currentWriter.Prospective.GatewaySuccessorExclusion, prior.Exclusion) || currentWriter.Prospective.GatewaySuccessorExclusionRelease == nil ||
				currentWriter.Prospective.GatewaySuccessorExclusionRelease.Outcome != "completed" || currentWriter.Prospective.GatewaySuccessorExclusionRelease.ReceiptSHA256 != receipt.digest() ||
				currentWriter.Prospective.GatewaySuccessorExclusionRelease.LockID != prior.Exclusion.LockID ||
				currentWriter.Prospective.GatewaySuccessorExclusionRelease.PlanSHA256 != receipt.Plan.digest() {
				return "", time.Time{}, ErrBoundary
			}
		}
		// The enable phase must not regress beyond the already signed recovery
		// review. That historical review need not still be within its TTL;
		// its exact digest was committed under a valid signature at recovery.
		if o.Enable {
			var record recoveryRecord
			var complete recoveryCompletion
			if f.read(o.prefix()+"-intent.json", &record) != nil || f.read(o.prefix()+"-complete.json", &complete) != nil || complete.IntentSHA256 != record.digest() {
				return "", time.Time{}, ErrBoundary
			}
			old, _, e := providerFile(f.root, record.Observation.reviewPrefix()+"review.json", 1<<20, f.uid, false)
			var priorRoute initialCurrentControllerRouteReview
			if e != nil || hashBytes(old) != complete.ReviewSHA256 || gatewayrpc.Decode(bytes.NewReader(old), &priorRoute) != nil || priorRoute.Pilot == nil || current.Pilot.WriterAuditSequence < priorRoute.Pilot.WriterAuditSequence {
				return "", time.Time{}, ErrBoundary
			}
			recoveryWriter, _, e := providerFile(f.root, record.Observation.reviewPrefix()+"writer.json", postTerminalWriterLimit(record.Observation), f.uid, false)
			if e != nil || hashBytes(recoveryWriter) != priorRoute.Pilot.WriterSHA256 || !prospectiveAuditExtends(recoveryWriter, newWriter) || !monotonePostTerminalLease(*priorRoute.Pilot, *current.Pilot) {
				return "", time.Time{}, ErrBoundary
			}

		}
	}
	return hashBytes(raw), end, nil
}

func decodeEnrolledWriter(raw []byte, w *admission.PilotWriterObservation) error {
	if len(raw) <= gatewayrpc.MaximumRequestBytes {
		return gatewayrpc.Decode(bytes.NewReader(raw), w)
	}
	if gatewayrpc.DecodePrivateEvidence(bytes.NewReader(raw), w, admission.PostTerminalProofMaxBytes) != nil || w.Prospective == nil || w.Prospective.PostTerminalRenewal == nil || !w.Prospective.PostTerminalRenewal.ValidPostTerminalTransition() {
		return ErrBoundary
	}
	return nil
}

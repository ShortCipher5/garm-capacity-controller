//go:build linux

package managedgarm

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

func validSuccessorObservation(o gatewaySuccessorObservation) bool {
	return o.Version == "managed-gateway-successor/v1" && validSpec(o.Candidate) && digest.MatchString(o.PlanSHA256) &&
		digest.MatchString(o.CandidateDefinitionSHA256) && digest.MatchString(o.OriginalDefinitionSHA256) &&
		digest.MatchString(o.FullDefinitionSHA256) && digest.MatchString(o.HistoricalIntentSHA256) &&
		digest.MatchString(o.StockOnlyFirewallSHA256) && digest.MatchString(o.ExecutableSHA256) &&
		digest.MatchString(o.HistoricalReceiptSHA256) && !o.Original.Enable && o.Original.PausedWriterSHA256 != ""
}

// Keep the old independent custody assertion exact; a native lock must never
// be represented as the reviewer's exclusive custody of the operator key.
func legacySuccessorCustody(raw []byte, review gatewaySuccessorReview) bool {
	var w admission.PilotWriterObservation
	if gatewayrpc.Decode(bytes.NewReader(raw), &w) != nil || w.Prospective == nil {
		return false
	}
	return len(w.Status.GatewaySuccessorExclusionHistory) == 0 && len(w.Prospective.GatewaySuccessorExclusionHistory) == 0 && w.Status.GatewaySuccessorExclusion == nil && w.Prospective.GatewaySuccessorExclusion == nil &&
		w.Status.GatewaySuccessorExclusionRelease == nil && w.Prospective.GatewaySuccessorExclusionRelease == nil &&
		review.Exclusion == nil && review.Custody.NoConcurrentWriterOperations &&
		review.Custody.WriterSHA256 == review.WriterSHA256 && !review.Custody.HeldUntil.Before(review.ExpiresAt)
}

// The E supervisor cannot contact the writer while its stock-only route is
// enforced. Independent direct status plus original WAL evidence demonstrates
// the exact durable exclusion. No release is possible before HeldUntil; a
// signed fresh assertion has no authority beyond that immutable window.
func checkedGatewaySuccessorExclusion(raw []byte, o gatewaySuccessorObservation, reviewerSPKI string, issuedAt, expiresAt time.Time) (*admission.GatewaySuccessorExclusion, error) {
	var w admission.PilotWriterObservation
	if gatewayrpc.Decode(bytes.NewReader(raw), &w) != nil || !pausedWriterMatches(w, o.Original) || w.Prospective == nil ||
		w.Status.GatewaySuccessorExclusion == nil || w.Prospective.GatewaySuccessorExclusion == nil ||
		w.Status.GatewaySuccessorExclusionRelease != nil || w.Prospective.GatewaySuccessorExclusionRelease != nil ||
		!reflect.DeepEqual(w.Status.GatewaySuccessorExclusionHistory, w.Prospective.GatewaySuccessorExclusionHistory) || !reflect.DeepEqual(w.Status.GatewaySuccessorExclusion, w.Prospective.GatewaySuccessorExclusion) {
		return nil, ErrBoundary
	}
	lock := w.Prospective.GatewaySuccessorExclusion
	pub, err := hex.DecodeString(lock.ReviewPublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, ErrBoundary
	}
	der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(pub))
	if err != nil || hashBytes(der) != reviewerSPKI || lock.ReviewKeySHA256 != reviewerSPKI ||
		!digest.MatchString(lock.LockID) || !digest.MatchString(lock.OperationID) || lock.PlanSHA256 != o.PlanSHA256 ||
		lock.LineageID != o.Original.LineageID || lock.AuthorityID != w.Status.AuthorityID ||
		lock.ControllerID != w.Status.ControllerID || lock.QualificationID != w.Status.QualificationID ||
		lock.Generation != w.Status.Generation || lock.ActivationSHA256 != w.Prospective.ActivationSHA256 ||
		lock.PauseOperationSHA256 != w.Prospective.PauseOperationSHA256 || lock.PauseOperationSequence != w.Prospective.PauseOperationSequence ||
		lock.AuditSequence <= lock.PauseOperationSequence || lock.AuditSequence > w.Status.AuditSequence ||
		lock.AcquiredAt.IsZero() || lock.AcquiredAt.After(w.ObservedAt) || lock.AcquiredAt.After(issuedAt) ||
		(!expiresAt.IsZero() && (!issuedAt.Before(expiresAt) || lock.HeldUntil.Before(expiresAt))) {
		return nil, ErrBoundary
	}
	return lock, nil
}

// SignGatewaySuccessorExclusionReview is an explicit alternative to
// independent exclusive credential custody. The reviewer must independently
// obtain authenticated lock status, original WAL proof and actual site and
// candidate measurements. A shared administrative login is not a claim of
// credential custody.
func SignGatewaySuccessorExclusionReview(key ed25519.PrivateKey, report, writer []byte) ([]byte, []byte, error) {
	var o gatewaySuccessorObservation
	if len(key) != ed25519.PrivateKeySize || gatewayrpc.Decode(bytes.NewReader(report), &o) != nil || !validSuccessorObservation(o) {
		return nil, nil, ErrBoundary
	}
	now := time.Now().UTC()
	a, err := checkPilotWriter(writer, o.Original, now)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, nil, ErrBoundary
	}
	expires := a.WriterObservedAt.Add(15 * time.Minute)
	lock, err := checkedGatewaySuccessorExclusion(writer, o, hashBytes(der), now, expires)
	if err != nil {
		return nil, nil, ErrBoundary
	}
	raw, err := json.Marshal(gatewaySuccessorReview{Observation: o, WriterSHA256: a.WriterSHA256, WriterAuditSequence: a.WriterAuditSequence, Exclusion: lock, WriterObservedAt: a.WriterObservedAt, IssuedAt: now, ExpiresAt: expires})
	if err != nil {
		return nil, nil, ErrBoundary
	}
	return raw, ed25519.Sign(key, raw), nil
}

//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// NativeCreateTerminalWitness reports a correlated successful native task and
// the resource currently observed by the original owner. Incus operation
// resources carry names, not immutable incarnation IDs. This witness therefore
// establishes neither original incarnation nor settlement/fencing authority.
type NativeCreateTerminalWitness struct {
	scope, request, payload, evidence string
}

// JournalBinding exposes only safe correlation digests, not operation handles.
func (w NativeCreateTerminalWitness) JournalBinding() (scope, request, payload, evidence string, valid bool) {
	return w.scope, w.request, w.payload, w.evidence, bindingFingerprint(w.scope) &&
		bindingFingerprint(w.request) && bindingFingerprint(w.payload) && bindingFingerprint(w.evidence)
}

// ObserveNativeCreateTerminalWitness requires the existing central ledger's
// immutable accepted and succeeded records and the same fresh, sealed reads
// from the original owner. It never infers success from an absent operation,
// process exit, timeout, same-name lookup alone or operator-supplied UUID.
func (s *SQLiteStore) ObserveNativeCreateTerminalWitness(ctx context.Context, claimID, requestDigest, fileOwner string, file nativeidentity.OperationRecord, original nativeidentity.Observation, accepted, terminal nativeidentity.OperationObservation) (NativeCreateTerminalWitness, error) {
	if s == nil || !terminal.Valid() || terminal.OwnerServerLeaf() != fileOwner || terminal.ObservedAt().Before(accepted.ObservedAt()) {
		return NativeCreateTerminalWitness{}, ErrNativeOperation
	}
	r := terminal.Record()
	expected := file
	expected.Outcome = "succeeded"
	expected.ResourceID = r.ResourceID
	if !r.Valid() || r != expected {
		return NativeCreateTerminalWitness{}, ErrNativeOperation
	}
	if err := s.CheckNativeCreateCheckpoint(ctx, claimID, requestDigest, fileOwner, file, original, accepted); err != nil {
		return NativeCreateTerminalWitness{}, err
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		previous, err := nativeReceiptRecord(tx, claimID, "accepted")
		if err != nil || previous.Record != file || previous.OwnerServerLeaf != fileOwner {
			return ErrNativeOperation
		}
		success, err := nativeReceiptRecord(tx, claimID, "succeeded")
		if err != nil || success.Record != r || success.OwnerServerLeaf != fileOwner ||
			success.ObservedAt.Before(previous.ObservedAt) || !nativeEvidenceFresh(tx, terminal.ObservedAt(), s.now()) {
			return ErrNativeOperation
		}
		return nil
	})
	if err != nil {
		return NativeCreateTerminalWitness{}, err
	}
	d := original.Record()
	scope := nativeidentity.Fingerprint([]byte(strings.Join([]string{
		"native-owner-create-dispatch/v1", d.DomainID, d.NativeServerKey, d.NativeOrigin, d.NativeScope,
		d.PolicyDigest, d.OwnerServerLeaf,
	}, "\x00")))
	raw, err := json.Marshal(r)
	if err != nil {
		return NativeCreateTerminalWitness{}, ErrNativeOperation
	}
	evidence := nativeidentity.Fingerprint(append([]byte("native-owner-terminal-witness/v1\x00"), raw...))
	return NativeCreateTerminalWitness{scope: scope, request: claimID, payload: requestDigest, evidence: evidence}, nil
}

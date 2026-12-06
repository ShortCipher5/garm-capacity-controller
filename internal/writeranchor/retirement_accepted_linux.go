//go:build linux

package writeranchor

import "context"

// RetirementAccepted commits a canonical accepted-operation record supplied by
// the live owner only after its native operation and managed-surface postcheck
// both succeeded. It does not prove terminal success or resource reclamation.
type RetirementAccepted struct {
	ClaimID      string
	OperationID  string
	RecordSHA256 string
}

// RecordRetirementAccepted appends one acceptance commitment to the journal.
// pinned must come from the independent head store, not from this journal.
// The caller must advance that independent head before exposing acceptance.
// No result grants permission to issue or retry any native operation.
func (s *Store) RecordRetirementAccepted(ctx context.Context, binding Binding, spend RetirementSpend, spent, pinned Head, accepted RetirementAccepted) (Head, error) {
	if s == nil || s.binding != binding || !binding.valid() ||
		!spent.valid() || !pinned.valid() || pinned.Epoch < spent.Epoch ||
		(pinned.Epoch == spent.Epoch && pinned != spent) || pinned.Epoch == maxEpoch ||
		!digest(accepted.ClaimID) || accepted.OperationID == "" || len(accepted.OperationID) > 128 ||
		!digest(accepted.RecordSHA256) ||
		!spend.ExpectedHead.valid() || spend.ExpectedHead.Epoch == maxEpoch ||
		!digest(spend.Allocation) || !digest(spend.Incarnation) || !digest(spend.Generation) {
		return Head{}, ErrConflict
	}
	id := retirementHash("garm-retirement-allocation/v1", spend.Allocation)
	expected := Head{
		Epoch: spend.ExpectedHead.Epoch + 1,
		CheckpointSHA256: retirementHash("garm-retirement-spend/v1", binding.Lineage,
			spend.ExpectedHead.CheckpointSHA256, id, spend.Incarnation, spend.Generation),
	}
	if spent != expected {
		return Head{}, ErrConflict
	}
	r, err := s.Original(ctx, id)
	if err != nil {
		return Head{}, err
	}
	if r == nil || r.State != "committed" || r.Advance.Previous != spend.ExpectedHead || r.Advance.Next != spent {
		return Head{}, ErrConflict
	}
	a := Advance{
		RequestID: retirementHash("garm-retirement-accepted-allocation/v1", spend.Allocation),
		Previous:  pinned,
		Next: Head{
			Epoch: pinned.Epoch + 1,
			CheckpointSHA256: retirementHash("garm-retirement-accepted/v1", binding.Lineage,
				pinned.CheckpointSHA256, spent.CheckpointSHA256, id, accepted.ClaimID,
				accepted.OperationID, accepted.RecordSHA256),
		},
	}
	if err := s.Prepare(ctx, a); err != nil {
		return Head{}, err
	}
	if err := s.Commit(ctx, a); err != nil {
		return Head{}, err
	}
	return a.Next, nil
}

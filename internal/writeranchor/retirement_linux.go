//go:build linux

package writeranchor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

// RetirementSpend is one delivery opportunity, not evidence that DELETE was
// submitted or that the original runner has disappeared. All identities are
// SHA-256 commitments derived by the owner from its verified, original record.
type RetirementSpend struct {
	ExpectedHead Head
	Allocation   string
	Incarnation  string
	Generation   string
}

func retirementHash(prefix string, fields ...string) string {
	h := sha256.New()
	h.Write([]byte(prefix + "\x00"))
	for _, field := range fields {
		h.Write([]byte(field))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// SpendRetirement uses a dedicated retirement store, never the owner-epoch
// checkpoint lineage. The supplied head must come from independently retained
// trust. Calling Published on this same store is not a substitute.
//
// Only the caller whose Prepare and Commit both acknowledge success receives a
// delivery opportunity. No retry, lookup, or recovery method can return one.
func (s *Store) SpendRetirement(ctx context.Context, retirementBinding Binding, in RetirementSpend) (Head, error) {
	if s == nil || !retirementBinding.valid() || s.binding != retirementBinding ||
		!in.ExpectedHead.valid() || in.ExpectedHead.Epoch == maxEpoch ||
		!digest(in.Allocation) || !digest(in.Incarnation) || !digest(in.Generation) {
		return Head{}, ErrConflict
	}
	// The uniqueness key is independent of owner generation and of the
	// controller's retirement claim. Neither can reopen the same allocation.
	id := retirementHash("garm-retirement-allocation/v1", in.Allocation)
	a := Advance{
		RequestID: id,
		Previous:  in.ExpectedHead,
		Next: Head{
			Epoch: in.ExpectedHead.Epoch + 1,
			CheckpointSHA256: retirementHash("garm-retirement-spend/v1", retirementBinding.Lineage,
				in.ExpectedHead.CheckpointSHA256, id, in.Incarnation, in.Generation),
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

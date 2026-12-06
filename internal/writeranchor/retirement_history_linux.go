//go:build linux

package writeranchor

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"os"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

const maxRetirementHistory = 256

// ErrRetirementHistoryLimit is a safe hold, not authority to compact, release, or redispatch.
var ErrRetirementHistoryLimit = errors.New("retirement history exceeds the 256-link verification window; retain allocation")

type RetirementLookupIdentity struct {
	Allocation  string
	Incarnation string
	Generation  string
	ClaimID     string
}

type RetirementHistoricalReceipt struct {
	Spend              RetirementSpend
	Spent              Head
	AcceptancePrevious Head
	AcceptanceHead     Head
	Operation          nativeidentity.RetirementOperationRecord
}

type retirementTransition struct {
	Kind     string
	Spend    RetirementSpend
	Spent    Head
	Previous Head
	Accepted RetirementAccepted
}

func (m retirementTransition) advance(binding Binding) (Advance, bool) {
	if !binding.valid() || !m.Previous.valid() || m.Previous.Epoch == maxEpoch || !m.Spend.ExpectedHead.valid() ||
		m.Spend.ExpectedHead.Epoch == maxEpoch || !digest(m.Spend.Allocation) || !digest(m.Spend.Incarnation) || !digest(m.Spend.Generation) {
		return Advance{}, false
	}
	id := retirementHash("garm-retirement-allocation/v1", m.Spend.Allocation)
	spent := Head{Epoch: m.Spend.ExpectedHead.Epoch + 1, CheckpointSHA256: retirementHash("garm-retirement-spend/v1", binding.Lineage,
		m.Spend.ExpectedHead.CheckpointSHA256, id, m.Spend.Incarnation, m.Spend.Generation)}
	out := Advance{RequestID: id, Previous: m.Previous, Next: spent}
	switch m.Kind {
	case "spend":
		if m.Spent != (Head{}) || m.Accepted != (RetirementAccepted{}) || m.Previous != m.Spend.ExpectedHead {
			return Advance{}, false
		}
	case "accepted":
		if m.Spent != spent || m.Previous.Epoch < spent.Epoch || (m.Previous.Epoch == spent.Epoch && m.Previous != spent) ||
			!digest(m.Accepted.ClaimID) || !digest(m.Accepted.RecordSHA256) || m.Accepted.OperationID == "" || len(m.Accepted.OperationID) > 128 {
			return Advance{}, false
		}
		out.RequestID = retirementHash("garm-retirement-accepted-allocation/v1", m.Spend.Allocation)
		out.Next = Head{Epoch: m.Previous.Epoch + 1, CheckpointSHA256: retirementHash("garm-retirement-accepted/v1", binding.Lineage,
			m.Previous.CheckpointSHA256, spent.CheckpointSHA256, id, m.Accepted.ClaimID, m.Accepted.OperationID, m.Accepted.RecordSHA256)}
	default:
		return Advance{}, false
	}
	return out, out.valid()
}

// stageRetirementTransition retains the inputs to rederive a checkpoint. A
// staged file without both the exact commit and independent head authorizes nothing.
func stageRetirementTransition(dir string, b Binding, m retirementTransition) error {
	a, ok := m.advance(b)
	if !ok {
		return ErrConflict
	}
	raw, err := json.Marshal(m)
	if err != nil || len(raw) > maxReply {
		return ErrConflict
	}
	d, err := retirementReceiptDirectory(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	dfd := int(d.Fd())
	tmp := ".transition-" + rand.Text()
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return ErrUnavailable
	}
	defer unix.Unlinkat(dfd, tmp, 0)
	f := os.NewFile(uintptr(fd), tmp)
	n, writeErr := f.Write(raw)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || n != len(raw) || syncErr != nil || closeErr != nil {
		return ErrUncertain
	}
	name := a.Next.CheckpointSHA256
	if err := unix.Renameat2(dfd, tmp, dfd, name, unix.RENAME_NOREPLACE); err != nil {
		if err != unix.EEXIST || !bytes.Equal(readRetirementReceipt(dfd, name), raw) {
			return ErrConflict
		}
	}
	if d.Sync() != nil {
		return ErrUncertain
	}
	return nil
}

func readRetirementTransition(dfd int, b Binding, advance Advance) (retirementTransition, error) {
	raw := readRetirementReceipt(dfd, advance.Next.CheckpointSHA256)
	var meta retirementTransition
	if len(raw) == 0 || len(raw) > maxReply || json.Unmarshal(raw, &meta) != nil {
		return meta, ErrUnavailable
	}
	canonical, err := json.Marshal(meta)
	derived, ok := meta.advance(b)
	if err != nil || !bytes.Equal(raw, canonical) || !ok || derived != advance {
		return meta, ErrConflict
	}
	return meta, nil
}

func (q RetirementLookupIdentity) valid() bool {
	return digest(q.Allocation) && digest(q.Incarnation) && digest(q.Generation) && digest(q.ClaimID)
}

func checkRetirementTransitionSpend(ctx context.Context, tx *sql.Tx, m retirementTransition) error {
	if m.Kind == "spend" {
		return nil
	}
	id := retirementHash("garm-retirement-allocation/v1", m.Spend.Allocation)
	orig, err := scanReceipt(tx.QueryRowContext(ctx, projection+"WHERE request_id=?", id))
	if err != nil || orig == nil || orig.State != "committed" || orig.Advance.Previous != m.Spend.ExpectedHead || orig.Advance.Next != m.Spent {
		return ErrConflict
	}
	return nil
}

// lookupRetirementReceipt authenticates the complete digest ancestry from the
// exact original spent allocation to the current independently pinned head.
// Legacy entries without retained transition inputs and overlong chains hold.
func (s *Store) lookupRetirementReceipt(ctx context.Context, dir string, heads RetirementHeadAuthority, e RetirementEnrollment, q RetirementLookupIdentity) (RetirementHistoricalReceipt, error) {
	var out RetirementHistoricalReceipt
	if s == nil || heads == nil || !e.valid() || s.binding != e.Binding || !q.valid() || q.Generation != e.OwnerGeneration {
		return out, ErrConflict
	}
	pin, err := heads.CurrentRetirementHead(ctx, e.Binding, e.OwnerGeneration)
	if err != nil || !pin.valid() {
		return out, ErrUnavailable
	}
	d, err := retirementReceiptDirectory(dir)
	if err != nil {
		return out, err
	}
	defer d.Close()
	dfd := int(d.Fd())
	err = s.tx(ctx, false, func(ctx context.Context, tx *sql.Tx, status Status) error {
		if status.Pending != nil || status.Head != pin {
			return ErrConflict
		}
		id := retirementHash("garm-retirement-allocation/v1", q.Allocation)
		spent, err := scanReceipt(tx.QueryRowContext(ctx, projection+"WHERE request_id=?", id))
		if err != nil || spent == nil || spent.State != "committed" || spent.Advance.Next.Epoch > pin.Epoch {
			return ErrConflict
		}
		if pin.Epoch-spent.Advance.Next.Epoch >= maxRetirementHistory {
			return ErrRetirementHistoryLimit
		}
		rows, err := tx.QueryContext(ctx, projection+"WHERE next_epoch>=? AND next_epoch<=? ORDER BY next_epoch LIMIT ?", spent.Advance.Next.Epoch, pin.Epoch, maxRetirementHistory)
		if err != nil {
			return ErrUnavailable
		}
		var chain []Receipt
		for rows.Next() {
			var r Receipt
			if rows.Scan(&r.Advance.RequestID, &r.Advance.Previous.Epoch, &r.Advance.Previous.CheckpointSHA256,
				&r.Advance.Next.Epoch, &r.Advance.Next.CheckpointSHA256, &r.State) != nil {
				_ = rows.Close()
				return ErrUnavailable
			}
			chain = append(chain, r)
		}
		err = rows.Err()
		closeErr := rows.Close()
		if err != nil || closeErr != nil || uint64(len(chain)) != pin.Epoch-spent.Advance.Next.Epoch+1 {
			return ErrConflict
		}
		stepHead := spent.Advance.Previous
		var accepted RetirementAccepted
		for i, r := range chain {
			if !r.Advance.valid() || r.State != "committed" || r.Advance.Previous != stepHead {
				return ErrConflict
			}
			meta, err := readRetirementTransition(dfd, e.Binding, r.Advance)
			if err != nil || meta.Spend.Generation != q.Generation || checkRetirementTransitionSpend(ctx, tx, meta) != nil {
				return ErrConflict
			}
			if i == 0 {
				if meta.Kind != "spend" || meta.Spend.Allocation != q.Allocation || meta.Spend.Incarnation != q.Incarnation || r.Advance.RequestID != id {
					return ErrConflict
				}
				out.Spend = meta.Spend
				out.Spent = r.Advance.Next
			}
			if meta.Kind == "accepted" && meta.Spend.Allocation == q.Allocation {
				if accepted != (RetirementAccepted{}) || meta.Accepted.ClaimID != q.ClaimID || meta.Spend != out.Spend || meta.Spent != out.Spent {
					return ErrConflict
				}
				accepted = meta.Accepted
				out.AcceptancePrevious = r.Advance.Previous
				out.AcceptanceHead = r.Advance.Next
			}
			stepHead = r.Advance.Next
		}
		if stepHead != pin || accepted == (RetirementAccepted{}) {
			return ErrConflict
		}
		raw := readRetirementReceipt(dfd, accepted.RecordSHA256)
		if json.Unmarshal(raw, &out.Operation) != nil {
			return ErrUnavailable
		}
		canonical, actual, err := canonicalRetirementAccepted(out.Operation)
		if err != nil || actual != accepted || !bytes.Equal(raw, canonical) {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return RetirementHistoricalReceipt{}, err
	}
	after, err := heads.CurrentRetirementHead(ctx, e.Binding, e.OwnerGeneration)
	if err != nil || after != pin || ctx.Err() != nil {
		return RetirementHistoricalReceipt{}, ErrConflict
	}
	published, err := s.Published(ctx)
	if err != nil || published != pin || ctx.Err() != nil {
		return RetirementHistoricalReceipt{}, ErrConflict
	}
	return out, nil
}

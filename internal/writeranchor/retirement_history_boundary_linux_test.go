//go:build linux

package writeranchor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

func TestRetirementHistoryWindowBoundaryAndCancellation(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "receipts")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var fs unix.Statfs_t
	if unix.Statfs(dir, &fs) == nil && fs.Type == unix.TMPFS_MAGIC {
		t.Skip("retirement receipts require durable storage")
	}
	_, b, initial, s := fixture(t)
	e := RetirementEnrollment{Binding: b, OwnerSPKISHA256: repeated("9"), OwnerGeneration: repeated("3")}
	spend := RetirementSpend{ExpectedHead: initial, Allocation: repeated("1"), Incarnation: repeated("2"), Generation: e.OwnerGeneration}
	operation := nativeidentity.RetirementOperationRecord{
		PermitID: "permit", IntentDigest: repeated("4"), ClaimID: repeated("5"), RequestDigest: repeated("6"),
		DomainID: "domain", PolicyDigest: repeated("7"), NativeName: "runner", ResourceID: "resource",
		Dataset: "pool/runner", DatasetGUID: "1234", Step: "delete", OperationID: "operation", Outcome: "accepted",
	}
	accepted, err := StageRetirementAccepted(dir, operation)
	if err != nil {
		t.Fatal(err)
	}
	first := retirementTransition{Kind: "spend", Spend: spend, Previous: initial}
	a, ok := first.advance(b)
	if !ok {
		t.Fatal("invalid original spend fixture")
	}
	second := retirementTransition{Kind: "accepted", Spend: spend, Previous: a.Next, Spent: a.Next, Accepted: accepted}
	// Synthetic history is batched in one transaction, with no fsync per link.
	// This exercises the real lookup; production journal durability is covered elsewhere.
	appendHistory := func(from, to int) Head {
		t.Helper()
		var tail Head
		err := s.tx(ctx, true, func(ctx context.Context, tx *sql.Tx, status Status) error {
			tail = status.Head
			for i := from; i < to; i++ {
				later := RetirementSpend{ExpectedHead: tail, Allocation: retirementHash("fixture", strconv.Itoa(i)),
					Incarnation: spend.Incarnation, Generation: spend.Generation}
				meta := retirementTransition{Kind: "spend", Spend: later, Previous: tail}
				switch i {
				case 0:
					meta = first
				case 1:
					meta = second
				}
				advance, ok := meta.advance(b)
				if !ok || advance.Previous != tail {
					return ErrConflict
				}
				raw, err := json.Marshal(meta)
				if err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Join(dir, advance.Next.CheckpointSHA256), raw, 0600); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, "INSERT INTO advances VALUES(?,?,?,?,?,'committed')",
					advance.Next.Epoch, advance.RequestID, advance.Previous.Epoch, advance.Previous.CheckpointSHA256, advance.Next.CheckpointSHA256); err != nil {
					return err
				}
				if err := compareAndAdvanceHead(ctx, tx, advance); err != nil {
					return err
				}
				tail = advance.Next
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return tail
	}
	inside := appendHistory(0, maxRetirementHistory)
	q := RetirementLookupIdentity{Allocation: spend.Allocation, Incarnation: spend.Incarnation, Generation: spend.Generation, ClaimID: operation.ClaimID}
	got, err := s.lookupRetirementReceipt(ctx, dir, receiptTestHeads{inside}, e, q)
	if err != nil || got.Operation != operation {
		t.Fatalf("exactly 256 links should permit archival read: %+v %v", got, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := s.lookupRetirementReceipt(canceled, dir, receiptTestHeads{inside}, e, q); err == nil || got != (RetirementHistoricalReceipt{}) {
		t.Fatalf("canceled lookup returned a receipt: %+v %v", got, err)
	}
	outside := appendHistory(maxRetirementHistory, maxRetirementHistory+1)
	if got, err := s.lookupRetirementReceipt(ctx, dir, receiptTestHeads{outside}, e, q); !errors.Is(err, ErrRetirementHistoryLimit) || got != (RetirementHistoricalReceipt{}) {
		t.Fatalf("257 links must hold without a receipt: %+v %v", got, err)
	}
	spend.ExpectedHead = outside
	if got, err := s.SpendRetirement(ctx, b, spend); err == nil || got != (Head{}) {
		t.Fatalf("archival hold reopened spent allocation: %+v %v", got, err)
	}
	if got, err := s.Published(ctx); err != nil || got != outside {
		t.Fatalf("hold changed the journal head: %+v %v", got, err)
	}
}

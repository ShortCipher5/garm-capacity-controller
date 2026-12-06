//go:build linux

package writeranchor

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

type receiptTestHeads struct{ head Head }

func (h receiptTestHeads) CurrentRetirementHead(context.Context, Binding, string) (Head, error) {
	return h.head, nil
}

func (receiptTestHeads) AdvanceRetirementHead(context.Context, Binding, string, Head, Head) error {
	return ErrConflict
}

func TestRetirementReceiptBytesRequireAnchoredExactAcceptance(t *testing.T) {
	ctx := t.Context()
	dir := filepath.Join(t.TempDir(), "receipts")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var fs unix.Statfs_t
	if unix.Statfs(dir, &fs) == nil && fs.Type == unix.TMPFS_MAGIC {
		t.Skip("receipt bytes require durable rather than tmpfs storage")
	}
	path, binding, initial, s := fixture(t)
	spend := RetirementSpend{ExpectedHead: initial, Allocation: repeated("1"), Incarnation: repeated("2"), Generation: repeated("3")}
	enrollment := RetirementEnrollment{Binding: binding, OwnerSPKISHA256: repeated("9"), OwnerGeneration: spend.Generation}
	record := nativeidentity.RetirementOperationRecord{
		PermitID: "permit", IntentDigest: repeated("4"), ClaimID: repeated("5"), RequestDigest: repeated("6"),
		DomainID: "domain", PolicyDigest: repeated("7"), NativeName: "runner", ResourceID: "resource",
		Dataset: "pool/runner", DatasetGUID: "1234", Step: "delete", OperationID: "operation", Outcome: "accepted",
	}
	unknown := record
	unknown.Outcome = "unknown"
	if _, err := StageRetirementAccepted(dir, unknown); err == nil {
		t.Fatal("staged unknown result as acceptance")
	}
	a, err := StageRetirementAccepted(dir, record)
	if err != nil {
		t.Fatal(err)
	}
	if duplicate, err := StageRetirementAccepted(dir, record); err != nil || duplicate != a {
		t.Fatalf("stage identical bytes: %+v %v", duplicate, err)
	}
	spent, err := s.SpendRetirement(ctx, binding, spend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadCommittedRetirementAccepted(ctx, dir, receiptTestHeads{spent}, enrollment, spend, spent, a); err == nil {
		t.Fatal("staging alone permitted readback")
	}
	anchored, err := s.RecordRetirementAccepted(ctx, binding, spend, spent, spent, a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadCommittedRetirementAccepted(ctx, dir, receiptTestHeads{spent}, enrollment, spend, spent, a); err == nil {
		t.Fatal("unanchored local acceptance permitted readback")
	}
	reopened, err := Open(ctx, path, binding, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	heads := receiptTestHeads{anchored}
	got, err := reopened.ReadCommittedRetirementAccepted(ctx, dir, heads, enrollment, spend, spent, a)
	if err != nil || got != record {
		t.Fatalf("read exact anchored record after reopen: %+v %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(dir, a.RecordSHA256), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.ReadCommittedRetirementAccepted(ctx, dir, heads, enrollment, spend, spent, a); err == nil {
		t.Fatal("tampered receipt permitted readback")
	}
}

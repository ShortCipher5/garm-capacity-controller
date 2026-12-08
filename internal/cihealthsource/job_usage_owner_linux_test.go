package cihealthsource

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// The public sidecar opener enforces the documented source capability matrix.
// No documented source proves the exact original-allocation join, so the
// reviewed sidecar must refuse to open at all: nothing is created, adopted or
// repaired, and no producer exists to register.
func TestOwnedCycleHistoryUsageAttachmentsFailClosedWithoutQualifiedSource(t *testing.T) {
	source, _, _, scopes := historySourceCycle(t)
	_, root := serviceHistoryRoot(t)
	usagePath, usageRoot := serviceHistoryRoot(t)
	ctx := t.Context()
	owned, _, err := OpenOwnedCycleHistory(ctx, source, OwnedCycleHistoryInput{Enabled: true, Root: root, Initialize: true, Workflows: scopes[:1]})
	if err != nil {
		t.Fatal(err)
	}
	if store, err := owned.OpenUsageAttachments(ctx, usageRoot); store != nil || !errors.Is(err, cihealth.ErrUsageAttachment) {
		t.Fatalf("unqualified documented source opened the sidecar: %v, %v", store, err)
	}
	if rows, err := os.ReadDir(usagePath); err != nil || len(rows) != 0 {
		t.Fatalf("refused sidecar opening touched the held root: %v, %v", rows, err)
	}
	if store, err := owned.OpenUsageAttachments(ctx, nil); store != nil || err != ErrCycleHistory {
		t.Fatal("missing reviewed root accepted", store, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if store, err := owned.OpenUsageAttachments(canceled, usageRoot); store != nil || err != ErrCycleHistory {
		t.Fatal("canceled opening accepted", store, err)
	}
	var missing *OwnedCycleHistory
	if store, err := missing.OpenUsageAttachments(ctx, usageRoot); store != nil || err != ErrCycleHistory {
		t.Fatal("missing owner accepted", store, err)
	}
	if err := owned.Close(); err != nil {
		t.Fatal(err)
	}
	if store, err := owned.OpenUsageAttachments(ctx, usageRoot); store != nil || err != ErrCycleHistory {
		t.Fatal("closed owner opened the sidecar", store, err)
	}
}

func TestBackgroundCycleHistoryObserveJobUsageRefusesUnboundUncommittedOrForeign(t *testing.T) {
	source, _, cycle, scopes := historySourceCycle(t)
	h, err := NewCycleHistory(heldCycleHistory(t), source, scopes[:1])
	if err != nil {
		t.Fatal(err)
	}
	var job cihealth.JobKey
	for _, fact := range cycle.Facts() {
		if fact.Key.RepositoryID == scopes[0].RepositoryID && fact.Key.WorkflowID == scopes[0].WorkflowID && len(fact.Jobs) > 0 {
			job = fact.Jobs[0].Key
		}
	}
	if job == (cihealth.JobKey{}) {
		t.Fatal("fixture supplied no job for the approved scope")
	}
	newBackground := func(background bool) *BackgroundCycleHistory {
		return &BackgroundCycleHistory{history: &OwnedCycleHistory{cell: &ownedCycleHistoryCell{
			history:    h,
			background: background,
			startup:    []HistoryExpectation{{Scope: scopes[0], Cursor: cihealth.HistoryCursor{Revision: 1}}},
		}}}
	}
	ctx := t.Context()
	var nilBackground *BackgroundCycleHistory
	if _, ok := nilBackground.ObserveJobUsage(ctx, cycle, &cihealth.UsageAttachmentStore{}, job); ok {
		t.Fatal("missing background history observed")
	}
	if _, ok := newBackground(false).ObserveJobUsage(ctx, cycle, &cihealth.UsageAttachmentStore{}, job); ok {
		t.Fatal("unbound owner observed")
	}
	bound := newBackground(true)
	bound.history.cell.closing.Store(true)
	if _, ok := bound.ObserveJobUsage(ctx, cycle, &cihealth.UsageAttachmentStore{}, job); ok {
		t.Fatal("closing owner observed")
	}
	bound = newBackground(true)
	if _, ok := bound.ObserveJobUsage(ctx, cycle, nil, job); ok {
		t.Fatal("missing sidecar observed")
	}
	if _, ok := bound.ObserveJobUsage(ctx, cycle, &cihealth.UsageAttachmentStore{}, job); ok {
		t.Fatal("foreign unopened sidecar observed")
	}
	uncommitted := job
	uncommitted.Attempt.WorkflowID++
	if _, ok := bound.ObserveJobUsage(ctx, cycle, &cihealth.UsageAttachmentStore{}, uncommitted); ok {
		t.Fatal("unreviewed workflow scope observed")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, ok := bound.ObserveJobUsage(canceled, cycle, &cihealth.UsageAttachmentStore{}, job); ok {
		t.Fatal("canceled observation kept its lease")
	}
}

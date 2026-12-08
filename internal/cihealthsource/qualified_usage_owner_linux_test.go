//go:build linux

package cihealthsource

import (
	"context"
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
)

func TestOwnedCycleHistoryOpenQualifiedUsageAttachmentsAndFailClosedStock(t *testing.T) {
	ctx := t.Context()
	source, _, _, scopes := historySourceCycle(t)
	scope := scopes[0]
	_, historyRoot := serviceHistoryRoot(t)
	_, usageRoot := serviceHistoryRoot(t)

	// Initialize an empty timing history and an empty qualified sidecar snapshot
	// offline, mirroring an independently reviewed pre-boot directory setup.
	seedHistory, err := cihealth.OpenHistory(ctx, cihealth.HistoryInput{Enabled: true, Root: historyRoot, Initialize: true})
	if err != nil {
		t.Fatal(err)
	}
	seedUsage, err := cihealth.OpenQualifiedUsageAttachments(ctx, cihealth.UsageAttachmentInput{
		Enabled: true, Root: usageRoot, History: seedHistory, Initialize: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := seedUsage.Close(); err != nil {
		t.Fatal(err)
	}
	if err := seedHistory.Close(); err != nil {
		t.Fatal(err)
	}

	owned, expect, err := OpenOwnedCycleHistory(ctx, source, OwnedCycleHistoryInput{
		Enabled: true, Root: historyRoot, Workflows: scopes[:1],
	})
	if err != nil {
		t.Fatal(err)
	}
	defer owned.Close()

	// Stock opener must still fail closed on the exact same directory.
	if store, err := owned.OpenUsageAttachments(ctx, usageRoot); store != nil || !errors.Is(err, cihealth.ErrUsageAttachment) {
		t.Fatalf("stock opener unexpectedly succeeded: store=%v err=%v", store, err)
	}

	// Qualified opener reopens the existing sidecar cleanly.
	store, err := owned.OpenQualifiedUsageAttachments(ctx, usageRoot)
	if err != nil || store == nil {
		t.Fatalf("qualified opener failed: %v", err)
	}
	defer store.Close()

	// Invalid inputs to OpenQualifiedUsageAttachments fail closed.
	if s, err := owned.OpenQualifiedUsageAttachments(ctx, nil); s != nil || err != ErrCycleHistory {
		t.Fatalf("nil root accepted: %v %v", s, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if s, err := owned.OpenQualifiedUsageAttachments(canceled, usageRoot); s != nil || err != ErrCycleHistory {
		t.Fatalf("canceled context accepted: %v %v", s, err)
	}

	owned.cell.background = true
	owned.cell.startup = expect
	owned.cell.lifetime = ctx
	bg := &BackgroundCycleHistory{history: owned}

	// Uncommitted/foreign workflow scope fails closed without touching GARM.
	foreignJob := cihealth.JobKey{
		Attempt: cihealth.AttemptKey{Source: scope.Source, RepositoryID: scope.RepositoryID, WorkflowID: scope.WorkflowID + 99, RunID: 1, Attempt: 1},
		JobID:   1,
	}
	if reason := bg.CollectProviderJobUsage(ctx, store, garmapi.ManagedRunningRegistrationScope{}, &garmapi.DemandClient{}, &jobcounters.Producer{}, foreignJob, "row", 1); reason != cihealth.UsageOmissionCollectionUnavailable {
		t.Fatalf("foreign workflow scope not refused: %q", reason)
	}
	if reason := bg.CollectProviderJobUsage(canceled, store, garmapi.ManagedRunningRegistrationScope{}, &garmapi.DemandClient{}, &jobcounters.Producer{}, foreignJob, "row", 1); reason != cihealth.UsageOmissionCollectionUnavailable {
		t.Fatalf("canceled collection not refused: %q", reason)
	}
	if reason := bg.CollectTypedProviderUsage(ctx, store, garmapi.ManagedRunningRegistrationScope{}, &garmapi.DemandClient{}, foreignJob, TypedUsageCollectionRequest{}); reason != cihealth.UsageOmissionCollectionUnavailable {
		t.Fatalf("empty typed collection not refused: %q", reason)
	}
}

func TestBackgroundCycleHistoryCollectRefusesAfterClose(t *testing.T) {
	ctx := t.Context()
	source, _, _, scopes := historySourceCycle(t)
	scope := scopes[0]
	_, historyRoot := serviceHistoryRoot(t)

	owned, expect, err := OpenOwnedCycleHistory(ctx, source, OwnedCycleHistoryInput{
		Enabled: true, Root: historyRoot, Initialize: true, Workflows: scopes[:1],
	})
	if err != nil {
		t.Fatal(err)
	}
	owned.cell.background = true
	owned.cell.startup = expect
	owned.cell.lifetime = ctx
	bg := &BackgroundCycleHistory{history: owned}
	if err := bg.Close(); err != nil {
		t.Fatal(err)
	}
	job := cihealth.JobKey{
		Attempt: cihealth.AttemptKey{Source: scope.Source, RepositoryID: scope.RepositoryID, WorkflowID: scope.WorkflowID, RunID: 1, Attempt: 1},
		JobID:   1,
	}
	if reason := bg.CollectProviderJobUsage(ctx, &cihealth.UsageAttachmentStore{}, garmapi.ManagedRunningRegistrationScope{}, &garmapi.DemandClient{}, &jobcounters.Producer{}, job, "row", 1); reason != cihealth.UsageOmissionCollectionUnavailable {
		t.Fatalf("closed background history accepted collection: %q", reason)
	}
}

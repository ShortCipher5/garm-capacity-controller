//go:build linux

package cihealthsource

import (
	"context"
	"os"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
)

// OpenQualifiedUsageAttachments reopens the bounded private job-usage sidecar
// against this exact owner's history instance using the qualified provider
// custody capability matrix (cihealth.ProviderCustodyMatrix). It must only be
// invoked when a deployment has separately reviewed and installed the provider
// custody producer; stock callers must continue using OpenUsageAttachments so
// stock/unqualified sources fail closed. Reopens only; never initializes or
// repairs the store.
func (s *OwnedCycleHistory) OpenQualifiedUsageAttachments(ctx context.Context, root *os.Root) (*cihealth.UsageAttachmentStore, error) {
	if s == nil || s.cell == nil || ctx == nil || ctx.Err() != nil || root == nil {
		return nil, ErrCycleHistory
	}
	cell := s.cell
	if cell.closing.Load() || !cell.mu.TryLock() {
		return nil, ErrCycleHistory
	}
	defer cell.mu.Unlock()
	if cell.closing.Load() || cell.history == nil || cell.history.history == nil {
		return nil, ErrCycleHistory
	}
	return cihealth.OpenQualifiedUsageAttachments(ctx, cihealth.UsageAttachmentInput{
		Enabled: true,
		History: cell.history.history,
		Root:    root,
	})
}

func (s *BackgroundCycleHistory) resolveCollectionScope(scope cihealth.HistoryScope) (*CycleHistory, cihealth.HistoryCursor, context.Context, bool) {
	if s == nil || s.history == nil || s.history.cell == nil {
		return nil, cihealth.HistoryCursor{}, nil, false
	}
	cell := s.history.cell
	if cell.closing.Load() || !cell.mu.TryLock() {
		return nil, cihealth.HistoryCursor{}, nil, false
	}
	defer cell.mu.Unlock()
	if !cell.background || cell.closing.Load() || cell.history == nil || cell.lifetime == nil || cell.lifetime.Err() != nil {
		return nil, cihealth.HistoryCursor{}, nil, false
	}
	for _, expectation := range cell.startup {
		if expectation.Scope == scope {
			return cell.history, expectation.Cursor, cell.lifetime, true
		}
	}
	return nil, cihealth.HistoryCursor{}, nil, false
}

// CollectProviderJobUsage runs one bounded completed-job collection against
// this background owner's exact committed workflow cursor and attaches the
// reduced projection to store. Never holds the background history lock across
// network or collector I/O; cancels immediately if the history owner closes.
func (s *BackgroundCycleHistory) CollectProviderJobUsage(
	ctx context.Context,
	store *cihealth.UsageAttachmentStore,
	scope garmapi.ManagedRunningRegistrationScope,
	garm *garmapi.DemandClient,
	producer *jobcounters.Producer,
	job cihealth.JobKey,
	rowID string,
	pageNumber int,
) cihealth.UsageOmissionReason {
	if !completedCollectionLive(ctx) || store == nil || garm == nil || producer == nil {
		return cihealth.UsageOmissionCollectionUnavailable
	}
	k := job.Attempt
	history, cursor, life, ok := s.resolveCollectionScope(cihealth.HistoryScope{
		Source: k.Source, RepositoryID: k.RepositoryID, WorkflowID: k.WorkflowID,
	})
	if !ok {
		return cihealth.UsageOmissionCollectionUnavailable
	}
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	unbind := context.AfterFunc(life, cancel)
	defer unbind()
	return NewProviderJobCollector(history, store, scope, garm, producer).Collect(callCtx, cursor, job, rowID, pageNumber)
}

// CollectTypedProviderUsage resolves this background owner's committed workflow
// cursor for job, closes producer via the typed original registration route,
// and attaches the reduced projection to store under one bounded deadline.
func (s *BackgroundCycleHistory) CollectTypedProviderUsage(
	ctx context.Context,
	store *cihealth.UsageAttachmentStore,
	scope garmapi.ManagedRunningRegistrationScope,
	garm *garmapi.DemandClient,
	job cihealth.JobKey,
	req TypedUsageCollectionRequest,
) cihealth.UsageOmissionReason {
	if !completedCollectionLive(ctx) || store == nil || garm == nil || req.Producer == nil || req.Ledger == nil {
		return cihealth.UsageOmissionCollectionUnavailable
	}
	k := job.Attempt
	history, cursor, life, ok := s.resolveCollectionScope(cihealth.HistoryScope{
		Source: k.Source, RepositoryID: k.RepositoryID, WorkflowID: k.WorkflowID,
	})
	if !ok {
		return cihealth.UsageOmissionCollectionUnavailable
	}
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	unbind := context.AfterFunc(life, cancel)
	defer unbind()
	req.Cursor = cursor
	return CollectTypedProviderUsage(callCtx, history, store, scope, garm, req)
}

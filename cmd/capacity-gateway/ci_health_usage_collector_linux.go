//go:build linux

package main

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
)

// qualifiedUsageCustodyInstall is the narrow opt-in installation boundary for
// a separately reviewed provider-local custody producer and its managed GARM
// registration reader. Stock capacity-gateway startup leaves this nil so
// stock/unqualified sources always stay fail-closed.
//
// Advisory only: attached records never feed sizing automation, autoscaling,
// dispatch, or runner teardown.
//
// Remaining Tier 1 owner dependency: no production command constructs this
// value yet; live production enablement waits on the Tier 1 owner exposing
// internal/jobcounters.HeldWorkload (from internal/nativecontrol/owner_linux.go
// after ObserveGuestIncarnation) and a separately authorized isolated
// qualification run.
type qualifiedUsageCustodyInstall struct {
	Scope    garmapi.ManagedRunningRegistrationScope
	GARM     *garmapi.DemandClient
	Ledger   *admission.SQLiteStore
	OnResult func(cihealth.UsageOmissionReason)
}

func (q *qualifiedUsageCustodyInstall) validFor(c configuration) bool {
	if q == nil || q.GARM == nil || c.CIHealth == nil {
		return false
	}
	s := q.Scope
	if s.SourceIdentity == "" || s.ControllerID == "" || s.RepositoryID == "" ||
		s.PoolID == "" || s.ProviderName == "" || s.OwnershipFingerprint == "" {
		return false
	}
	for _, repo := range c.CIHealth.Repositories {
		if repo.GarmID == s.RepositoryID {
			return true
		}
	}
	return false
}

// ciHealthUsageCollector owns the bounded off-critical-path worker for one
// qualified opt-in CI Health runtime. Stopping/closing drains the worker before
// the sidecar and timing history handles close.
type ciHealthUsageCollector struct {
	scope  garmapi.ManagedRunningRegistrationScope
	garm   *garmapi.DemandClient
	ledger *admission.SQLiteStore
	worker *cihealthsource.BoundedUsageWorker
}

func newCIHealthUsageCollector(install *qualifiedUsageCustodyInstall) *ciHealthUsageCollector {
	return &ciHealthUsageCollector{
		scope:  install.Scope,
		garm:   install.GARM,
		ledger: install.Ledger,
		worker: cihealthsource.NewBoundedUsageWorker(context.Background(), 0, install.OnResult),
	}
}

func (u *ciHealthUsageCollector) close() {
	if u == nil || u.worker == nil {
		return
	}
	u.worker.Close()
}

// attachConfiguredCIHistoryWithQualifiedUsage is the real opt-in startup path.
// When install is nil (all stock CLI startups), EnableCIHealthUsage still calls
// OwnedCycleHistory.OpenUsageAttachments and fails closed with the documented
// stock refusal. Only an explicit qualified installation opens the sidecar
// under cihealth.ProviderCustodyMatrix and starts the off-critical-path
// bounded collector worker.
func attachConfiguredCIHistoryWithQualifiedUsage(ctx context.Context, c configuration, runtime *ciHealthRuntime, install *qualifiedUsageCustodyInstall) error {
	if err := validateCIHealthConfiguration(c); err != nil {
		return err
	}
	if !c.EnableCIHealthHistory {
		if install != nil {
			return errCIHealthConfiguration
		}
		return nil
	}
	if install != nil && (!c.EnableCIHealthUsage || !install.validFor(c)) {
		return errCIHealthConfiguration
	}
	history := *c.CIHealth.History
	if runtime == nil || !runtime.source.LifetimeActive() {
		return historySourceUnavailable
	}
	if runtime.source.SourceID() != history.SourceID {
		return historySourceReviewMismatch
	}
	root, err := openCIHistoryRoot(ctx, history.directoryReview())
	if err != nil {
		return historyCustodyUnverified
	}
	defer root.Close()
	digest, _ := ciHistoryDigest(history.SnapshotSHA256)
	reviewed := make([]cihealthsource.HistoryExpectation, 0, len(history.Workflows))
	for _, w := range history.Workflows {
		reviewed = append(reviewed, cihealthsource.HistoryExpectation{
			Scope:  cihealth.HistoryScope{Source: history.SourceID, RepositoryID: w.RepositoryID, WorkflowID: w.WorkflowID},
			Cursor: cihealth.HistoryCursor{Revision: *w.Revision, Checkpoint: *w.Checkpoint},
		})
	}
	owned, exact, err := cihealthsource.ReopenReviewedCycleHistory(ctx, runtime.source, root, digest, reviewed)
	if err != nil {
		return historyStartupRefusal(err)
	}
	if err := attachConfiguredCIUsageWithInstall(ctx, c, owned, runtime, install); err != nil {
		_ = owned.Close()
		return err
	}
	if ctx.Err() != nil || runtime.attachOwnedHistoryWithTrends(owned, exact) != nil {
		runtime.disableHistory()
		_ = owned.Close()
		return errCIHealthConfiguration
	}
	if install != nil {
		runtime.attachUsageCollector(newCIHealthUsageCollector(install))
	}
	return nil
}

func attachConfiguredCIUsageWithInstall(ctx context.Context, c configuration, owned *cihealthsource.OwnedCycleHistory, runtime *ciHealthRuntime, install *qualifiedUsageCustodyInstall) error {
	if err := validateCIHealthConfiguration(c); err != nil {
		return err
	}
	if !c.EnableCIHealthUsage {
		return nil
	}
	if owned == nil || runtime == nil || !runtime.source.LifetimeActive() {
		return historySourceUnavailable
	}
	root, err := openCIHistoryRoot(ctx, c.CIHealth.Usage.directoryReview())
	if err != nil {
		return historyCustodyUnverified
	}
	defer root.Close()
	var store *cihealth.UsageAttachmentStore
	if install != nil {
		store, err = owned.OpenQualifiedUsageAttachments(ctx, root)
	} else {
		store, err = owned.OpenUsageAttachments(ctx, root)
	}
	if err != nil {
		return historyStartupRefusal(err)
	}
	if ctx.Err() != nil {
		_ = store.Close()
		return errCIHealthConfiguration
	}
	runtime.attachUsage(store)
	return nil
}

func (c *ciHealthRuntime) attachUsageCollector(collector *ciHealthUsageCollector) {
	c.historyMu.Lock()
	if c.historyDisabled {
		c.historyMu.Unlock()
		collector.close()
		return
	}
	c.usageCollector = collector
	c.historyMu.Unlock()
}

func (c *ciHealthRuntime) activeUsageHandles() (*cihealthsource.BackgroundCycleHistory, *cihealth.UsageAttachmentStore, *ciHealthUsageCollector) {
	c.historyMu.Lock()
	defer c.historyMu.Unlock()
	if c.historyDisabled {
		return nil, nil, nil
	}
	return c.history, c.usage, c.usageCollector
}

// submitCompletedUsage schedules one bounded completed-job collection off the
// runner's critical path. Returns false immediately if qualified collection is
// not installed, history/usage was detached, or the bounded worker is busy.
func (c *ciHealthRuntime) submitCompletedUsage(ctx context.Context, producer *jobcounters.Producer, job cihealth.JobKey, rowID string, pageNumber int) bool {
	if c == nil || producer == nil {
		return false
	}
	history, store, collector := c.activeUsageHandles()
	if history == nil || store == nil || collector == nil || collector.worker == nil {
		return false
	}
	scope, garm := collector.scope, collector.garm
	return collector.worker.TrySubmit(ctx, func(callCtx context.Context) cihealth.UsageOmissionReason {
		return history.CollectProviderJobUsage(callCtx, store, scope, garm, producer, job, rowID, pageNumber)
	})
}

// submitTypedCompletedUsage schedules one typed original-registration
// completion close and collection off the runner's critical path under a single
// bounded deadline.
func (c *ciHealthRuntime) submitTypedCompletedUsage(ctx context.Context, job cihealth.JobKey, req cihealthsource.TypedUsageCollectionRequest) bool {
	if c == nil || req.Producer == nil {
		return false
	}
	history, store, collector := c.activeUsageHandles()
	if history == nil || store == nil || collector == nil || collector.worker == nil {
		return false
	}
	if req.Ledger == nil {
		req.Ledger = collector.ledger
	}
	if req.Ledger == nil {
		return false
	}
	scope, garm := collector.scope, collector.garm
	return collector.worker.TrySubmit(ctx, func(callCtx context.Context) cihealth.UsageOmissionReason {
		return history.CollectTypedProviderUsage(callCtx, store, scope, garm, job, req)
	})
}

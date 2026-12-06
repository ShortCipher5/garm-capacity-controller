//go:build linux

package main

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// qualifiedUsageCustodyInstall is the narrow opt-in installation boundary for
// a separately reviewed provider-custody collection pipeline and its managed
// GARM registration reader. Stock capacity-gateway startup without
// --allow-installed-provider-job-usage leaves this nil so stock/unqualified
// sources always stay fail-closed.
//
// Advisory only: attached records never feed sizing automation, autoscaling,
// dispatch, or runner teardown.
type qualifiedUsageCustodyInstall struct {
	Scope    garmapi.ManagedRunningRegistrationScope
	Scopes   map[[2]string]garmapi.ManagedRunningRegistrationScope
	Owners   map[string]*nativecontrol.CounterWindowClient
	GARM     *garmapi.DemandClient
	Ledger   *admission.SQLiteStore
	OnResult func(cihealth.UsageOmissionReason)
}

func (q *qualifiedUsageCustodyInstall) validScope(s garmapi.ManagedRunningRegistrationScope, repos map[string]bool) bool {
	if s.SourceIdentity == "" || s.ControllerID == "" || s.RepositoryID == "" ||
		s.PoolID == "" || s.ProviderName == "" || s.OwnershipFingerprint == "" {
		return false
	}
	return repos[s.RepositoryID]
}

func (q *qualifiedUsageCustodyInstall) validFor(c configuration) bool {
	if q == nil || q.GARM == nil || c.CIHealth == nil {
		return false
	}
	repos := make(map[string]bool, len(c.CIHealth.Repositories))
	for _, repo := range c.CIHealth.Repositories {
		repos[repo.GarmID] = true
	}
	if len(q.Scopes) > 0 {
		for key, s := range q.Scopes {
			if key[0] != s.RepositoryID || key[1] != s.PoolID || !q.validScope(s, repos) {
				return false
			}
		}
		return true
	}
	return q.validScope(q.Scope, repos)
}

// buildInstalledProviderUsageCustody composes the deployable opt-in provider
// custody collector strictly from separately reviewed, installed capabilities:
//   - explicit --allow-installed-provider-job-usage + --allow-ci-health-usage-attachments
//   - --allow-ci-health-retained-history + --allow-ci-health-timing + --allow-job-observer
//   - reviewed managed GARM proxy credentials (c.Garm.ManagedProxy)
//   - reviewed exact-enrolled JobObserver owners (pinned TLS 1.3 mTLS CounterWindowClients)
//   - reviewed provider_scopes pinning exact (source, repo, pool, provider, ownership fingerprint)
//
// Returns (nil, noop, nil) when EnableInstalledProviderJobUsage is false so
// EnableCIHealthUsage alone never becomes a trust grant.
func buildInstalledProviderUsageCustody(c configuration, store *admission.SQLiteStore) (*qualifiedUsageCustodyInstall, func(), error) {
	noop := func() {}
	if !c.EnableInstalledProviderJobUsage {
		return nil, noop, nil
	}
	if err := validateInstalledProviderJobUsageConfiguration(c); err != nil {
		return nil, noop, err
	}
	if store == nil {
		return nil, noop, errCIHealthConfiguration
	}
	trust, err := securefiles.LoadTLS(c.Garm.TLS)
	if err != nil {
		return nil, noop, errCIHealthConfiguration
	}
	seenRepos := make(map[string]bool, len(c.CIHealth.Usage.ProviderScopes))
	repoList := make([]string, 0, len(c.CIHealth.Usage.ProviderScopes))
	scopes := make(map[[2]string]garmapi.ManagedRunningRegistrationScope, len(c.CIHealth.Usage.ProviderScopes))
	for _, raw := range c.CIHealth.Usage.ProviderScopes {
		key := [2]string{raw.RepositoryID, raw.PoolID}
		scopes[key] = garmapi.ManagedRunningRegistrationScope{
			SourceIdentity:       raw.SourceIdentity,
			ControllerID:         c.Controller,
			RepositoryID:         raw.RepositoryID,
			PoolID:               raw.PoolID,
			ProviderName:         raw.ProviderName,
			OwnershipFingerprint: raw.OwnershipFingerprint,
		}
		if !seenRepos[raw.RepositoryID] {
			seenRepos[raw.RepositoryID] = true
			repoList = append(repoList, raw.RepositoryID)
		}
	}
	demand, err := garmapi.NewManagedDemand(c.Garm.Endpoint, c.Garm.ProxyServerKeyPin, c.Controller, trust, c.Garm.Providers, repoList)
	if err != nil {
		return nil, noop, errCIHealthConfiguration
	}
	owners := make(map[string]*nativecontrol.CounterWindowClient, len(c.JobObserver.Owners))
	for _, h := range c.JobObserver.Owners {
		policy, err := nativeapi.NewPolicy(h.Policy)
		if err != nil || policy.Controller() != c.Controller {
			demand.Close()
			return nil, noop, errCIHealthConfiguration
		}
		if _, dup := owners[policy.DomainID()]; dup {
			demand.Close()
			return nil, noop, errCIHealthConfiguration
		}
		ownerTLS, err := securefiles.LoadTLS(h.OwnerTLS)
		if err != nil {
			demand.Close()
			return nil, noop, errCIHealthConfiguration
		}
		client, err := nativecontrol.NewCounterWindowClient(nativeidentity.Configuration{
			Endpoint:           h.OwnerEndpoint,
			TLS:                ownerTLS,
			OwnerServerLeaf:    h.OwnerServerLeaf,
			OwnerClientLeaf:    certLeafFingerprint(ownerTLS),
			DomainID:           policy.DomainID(),
			PolicyDigest:       policy.Digest(),
			ExpectedOwnerEpoch: h.ExpectedOwnerEpoch,
			ExpectedOwnerScope: h.ExpectedOwnerScope,
		})
		if err != nil {
			demand.Close()
			return nil, noop, errCIHealthConfiguration
		}
		owners[policy.DomainID()] = client
	}
	install := &qualifiedUsageCustodyInstall{
		Scopes: scopes,
		Owners: owners,
		GARM:   demand,
		Ledger: store,
	}
	return install, demand.Close, nil
}

// ciHealthUsageCollector owns the bounded off-critical-path worker for one
// qualified opt-in CI Health runtime. Stopping/closing drains the worker before
// the sidecar and timing history handles close.
type ciHealthUsageCollector struct {
	scope  garmapi.ManagedRunningRegistrationScope
	scopes map[[2]string]garmapi.ManagedRunningRegistrationScope
	owners map[string]*nativecontrol.CounterWindowClient
	garm   *garmapi.DemandClient
	ledger *admission.SQLiteStore
	cancel context.CancelFunc
	worker *cihealthsource.BoundedUsageWorker
}

func newCIHealthUsageCollector(life context.Context, install *qualifiedUsageCustodyInstall) *ciHealthUsageCollector {
	if life == nil {
		life = context.Background()
	}
	workerCtx, cancel := context.WithCancel(life)
	scopes := make(map[[2]string]garmapi.ManagedRunningRegistrationScope, len(install.Scopes))
	for k, v := range install.Scopes {
		scopes[k] = v
	}
	owners := make(map[string]*nativecontrol.CounterWindowClient, len(install.Owners))
	for k, v := range install.Owners {
		owners[k] = v
	}
	return &ciHealthUsageCollector{
		scope:  install.Scope,
		scopes: scopes,
		owners: owners,
		garm:   install.GARM,
		ledger: install.Ledger,
		cancel: cancel,
		worker: cihealthsource.NewBoundedUsageWorker(workerCtx, 0, install.OnResult),
	}
}

func (u *ciHealthUsageCollector) lookupScope(repositoryID, poolID string) (garmapi.ManagedRunningRegistrationScope, bool) {
	if u == nil {
		return garmapi.ManagedRunningRegistrationScope{}, false
	}
	if len(u.scopes) > 0 {
		s, ok := u.scopes[[2]string{repositoryID, poolID}]
		return s, ok
	}
	if u.scope.RepositoryID == repositoryID && u.scope.PoolID == poolID {
		return u.scope, true
	}
	return garmapi.ManagedRunningRegistrationScope{}, false
}

func (u *ciHealthUsageCollector) cancelOnly() {
	if u == nil || u.cancel == nil {
		return
	}
	u.cancel()
}

func (u *ciHealthUsageCollector) close() {
	if u == nil {
		return
	}
	if u.cancel != nil {
		u.cancel()
	}
	if u.worker != nil {
		u.worker.Close()
	}
}

// attachConfiguredCIHistoryWithQualifiedUsage is the real opt-in startup path.
// When install is nil (all stock CLI startups without
// --allow-installed-provider-job-usage), EnableCIHealthUsage still calls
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
		runtime.attachUsageCollector(newCIHealthUsageCollector(runtime.lifeCtx, install))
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

// submitRemoteCompletedUsage is the non-blocking jobobserver completion hook
// for the installed two-process provider-custody path. It returns false
// immediately (leaving jobobserver to release the receipt) when the worker
// queue is saturated, the owner domain or pool scope is not explicitly
// approved, or collection is not installed.
//
// Inside the bounded off-critical-path worker, it performs at most one
// serialized on-demand timing cycle if the newly completed job has not yet
// been committed by the 4-minute periodic timer, collects the remote owner
// counter window over pinned TLS 1.3, attaches the verified projection to the
// private sidecar, and refreshes the live CI Health snapshot on success.
func (c *ciHealthRuntime) submitRemoteCompletedUsage(ev jobobserver.ExactCompletionUsageEvent) bool {
	if c == nil || ev.Ctx == nil || ev.Release == nil {
		return false
	}
	history, store, collector := c.activeUsageHandles()
	if history == nil || store == nil || collector == nil || collector.worker == nil || collector.ledger == nil {
		return false
	}
	ownerClient := collector.owners[ev.Binding.DomainID]
	if ownerClient == nil {
		return false
	}
	scope, ok := collector.lookupScope(ev.Binding.Instance.Repository, ev.Binding.Instance.Pool)
	if !ok {
		return false
	}
	garm, ledger := collector.garm, collector.ledger
	return collector.worker.TrySubmit(ev.Ctx, func(callCtx context.Context) cihealth.UsageOmissionReason {
		defer ev.Release()
		req := cihealthsource.RemoteOwnerUsageRequest{
			Owner:        ownerClient,
			Ledger:       ledger,
			Registration: ev.Registration,
			Completion:   ev.Completion,
		}
		reason := history.CollectRemoteProviderJobUsage(callCtx, store, scope, garm, ev.Job, ev.Binding.Instance.ID, ev.PageNumber, req)
		if reason == cihealth.UsageOmissionCollectionUnavailable && callCtx.Err() == nil && ev.Registration.Current() {
			// The completed job may not yet be persisted in timing history
			// because periodic CI Health polling runs every 4 minutes while
			// completion receipts expire in 30 seconds. Run one serialized
			// timing sync off the runner critical path using the long-lived
			// runtime context (so published trend/usage display leases outlive
			// this worker call), then retry collection once.
			if c.runCycle(c.lifeCtx) && callCtx.Err() == nil && ev.Registration.Current() {
				if h2, s2, _ := c.activeUsageHandles(); h2 != nil && s2 != nil {
					reason = h2.CollectRemoteProviderJobUsage(callCtx, s2, scope, garm, ev.Job, ev.Binding.Instance.ID, ev.PageNumber, req)
				}
			}
		}
		if reason == cihealth.UsageOmissionNone && callCtx.Err() == nil {
			// Publish immediately using the long-lived runtime context so CI
			// Health exact job and workflow views retain live leases until the
			// next cycle or shutdown.
			_ = c.runCycle(c.lifeCtx)
		}
		return reason
	})
}

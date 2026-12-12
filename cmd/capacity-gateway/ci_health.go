package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
)

var errCIHealthConfiguration = errors.New("CI health timing configuration unavailable")

type ciHealthConfiguration struct {
	Repositories []demandobserver.CIHealthRepositoryPin `json:"repositories"`
	History      *ciHealthHistoryConfiguration          `json:"history,omitempty"`
	Usage        *ciHealthUsageConfiguration            `json:"usage,omitempty"`
}

func validateCIHealthConfiguration(c configuration) error {
	if c.CIHealth == nil && !c.EnableCIHealth && !c.EnableCIHealthHistory && !c.EnableCIHealthUsage && !c.EnableInstalledProviderJobUsage {
		return nil
	}
	if c.CIHealth == nil || !c.EnableCIHealth || c.Admin == nil || c.DemandObserverConfigFile == "" ||
		len(c.CIHealth.Repositories) == 0 || len(c.CIHealth.Repositories) > 4 {
		return errCIHealthConfiguration
	}
	ids := make(map[int64]bool, len(c.CIHealth.Repositories))
	locators := make(map[string]bool, len(c.CIHealth.Repositories))
	for _, p := range c.CIHealth.Repositories {
		if p.GitHubID <= 0 || p.GarmID == "" || len(p.GarmID) > 256 || ids[p.GitHubID] || locators[p.GarmID] {
			return errCIHealthConfiguration
		}
		ids[p.GitHubID], locators[p.GarmID] = true, true
	}
	if err := validateCIHealthHistoryConfiguration(c, ids); err != nil {
		return err
	}
	return validateCIHealthUsageConfiguration(c)
}

// ciHealthRuntime only polls the already-approved GitHub read source. It
// does not inspect GARM, schedule jobs, or use the admission database.
type ciHealthRuntime struct {
	source     *demandobserver.CIHealthSource
	snapshot   *adminview.CIHealthSnapshot
	repos      []string
	lifeCtx    context.Context
	lifeCancel context.CancelFunc
	// cycleMu serializes periodic timing cycles with bounded on-demand timing
	// sync triggered off the critical path when an authoritative job completes.
	cycleMu sync.Mutex
	queue   cihealthsource.QueueSightings
	// Optional owner-supplied history; ordinary timing construction never opens it.
	historyMu       sync.Mutex
	history         *cihealthsource.BackgroundCycleHistory
	historyDisabled bool
	historyTrends   bool
	// Optional reviewed retained job-usage sidecar; it is constructed only
	// behind the separate usage opt-in and never collects or initializes.
	// It shares historyMu so detachment takes ownership of both handles once.
	usage          *cihealth.UsageAttachmentStore
	usageCollector *ciHealthUsageCollector
	closedCol      *ciHealthUsageCollector
}

func buildCIHealth(c configuration, dc *demandobserver.Config) (*ciHealthRuntime, error) {
	if err := validateCIHealthConfiguration(c); err != nil {
		return nil, err
	}
	if !c.EnableCIHealth {
		return nil, nil
	}
	if dc == nil {
		return nil, errCIHealthConfiguration
	}
	source, err := demandobserver.NewCIHealthSource(*dc, demandobserver.CIHealthInput{Enabled: true, Repositories: c.CIHealth.Repositories})
	if err != nil || source == nil {
		return nil, errCIHealthConfiguration
	}
	approved := make([]adminview.CIHealthRepository, 0, len(c.CIHealth.Repositories))
	repos := make([]string, 0, len(c.CIHealth.Repositories))
	for _, repo := range source.Repositories() {
		approved = append(approved, adminview.CIHealthRepository{Source: source.SourceID(), RepositoryID: repo.GitHubID})
		repos = append(repos, repo.GarmID)
	}
	snapshot, err := adminview.NewCIHealthSnapshot(approved)
	if err != nil || len(repos) != len(c.CIHealth.Repositories) {
		source.Close()
		return nil, errCIHealthConfiguration
	}
	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	return &ciHealthRuntime{source: source, snapshot: snapshot, repos: repos, lifeCtx: lifeCtx, lifeCancel: lifeCancel}, nil
}

func (c *ciHealthRuntime) close() {
	if c.lifeCancel != nil {
		c.lifeCancel()
	}
	c.snapshot.Stop()
	c.source.Close()
	c.disableHistory()
	c.historyMu.Lock()
	col := c.closedCol
	c.closedCol = nil
	c.historyMu.Unlock()
	if col != nil {
		col.close()
	}
}

// attachUsage is a construction-time injection, never a settings action. It
// runs before the timing worker starts and the runtime owns closing.
func (c *ciHealthRuntime) attachUsage(store *cihealth.UsageAttachmentStore) {
	c.historyMu.Lock()
	c.usage = store
	c.historyMu.Unlock()
}

func (c *ciHealthRuntime) activeUsage() *cihealth.UsageAttachmentStore {
	c.historyMu.Lock()
	defer c.historyMu.Unlock()
	return c.usage
}

// attachOwnedHistory is a construction-time injection, never a settings
// action. Custody and workflow/revision review are independently provided.
func (c *ciHealthRuntime) attachOwnedHistory(owned *cihealthsource.OwnedCycleHistory, reviewed []cihealthsource.HistoryExpectation) error {
	return c.attachHistory(owned, reviewed, false)
}

// attachOwnedHistoryWithTrends is explicit consent to publish scoped
// aggregates through the same loopback owner endpoint. Ordinary timing
// configuration does not call it or open history.
func (c *ciHealthRuntime) attachOwnedHistoryWithTrends(owned *cihealthsource.OwnedCycleHistory, reviewed []cihealthsource.HistoryExpectation) error {
	return c.attachHistory(owned, reviewed, true)
}

func (c *ciHealthRuntime) attachHistory(owned *cihealthsource.OwnedCycleHistory, reviewed []cihealthsource.HistoryExpectation, trends bool) error {
	c.historyMu.Lock()
	defer c.historyMu.Unlock()
	if c.historyDisabled || c.history != nil {
		return cihealthsource.ErrCycleHistory
	}
	bind := owned.BindBackground
	if trends {
		bind = owned.BindBackgroundWithTrends
	}
	history, err := bind(c.source, reviewed)
	if err != nil {
		return err
	}
	c.history, c.historyTrends = history, trends
	return nil
}

func (c *ciHealthRuntime) hasHistoryTrends() bool {
	c.historyMu.Lock()
	defer c.historyMu.Unlock()
	return !c.historyDisabled && c.historyTrends
}

func (c *ciHealthRuntime) activeHistory() *cihealthsource.BackgroundCycleHistory {
	c.historyMu.Lock()
	defer c.historyMu.Unlock()
	if c.historyDisabled {
		return nil
	}
	return c.history
}

func (c *ciHealthRuntime) disableHistory() {
	c.historyMu.Lock()
	c.historyDisabled = true
	history, usage, collector := c.history, c.usage, c.usageCollector
	c.history, c.usage, c.usageCollector = nil, nil, nil
	if collector != nil {
		c.closedCol = collector
	}
	c.historyMu.Unlock()
	if collector != nil {
		// Cancel immediately without blocking on wg.Wait() here so an
		// off-critical-path cycle failure cannot self-deadlock the worker;
		// ciHealthRuntime.close() drains collector.close() cleanly.
		collector.cancelOnly()
	}
	if usage != nil {
		_ = usage.Close()
	}
	if history != nil {
		_ = history.Close()
	}
}

const (
	ciHealthCycleDelay   = 4 * time.Minute
	ciHealthCycleBackoff = 5 * time.Minute
	ciHealthRecentWindow = 24 * time.Hour
)

func (c *ciHealthRuntime) run(ctx context.Context) {
	defer c.disableHistory()
	defer c.snapshot.Withdraw()
	delay := ciHealthCycleDelay
	// The timing worker owns this identity-only handoff; it is cleared
	// before use and discarded when this exact worker exits.
	var next *cihealthsource.ActiveContinuation
	for ctx.Err() == nil {
		if c.runCycleContinuing(ctx, &next) {
			delay = ciHealthCycleDelay
		} else {
			delay = ciHealthCycleBackoff
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (c *ciHealthRuntime) runCycle(ctx context.Context) bool {
	return c.runCycleContinuing(ctx, nil)
}

func (c *ciHealthRuntime) hasUsageCollector() bool {
	if c == nil {
		return false
	}
	c.historyMu.Lock()
	defer c.historyMu.Unlock()
	return !c.historyDisabled && c.usageCollector != nil && c.usage != nil && c.history != nil
}

func (c *ciHealthRuntime) runCycleContinuing(ctx context.Context, next **cihealthsource.ActiveContinuation) bool {
	c.cycleMu.Lock()
	defer c.cycleMu.Unlock()
	var prior *cihealthsource.ActiveContinuation
	if next != nil {
		prior, *next = *next, nil
	}
	to := time.Now().UTC().Truncate(time.Second)
	cycle, err := cihealthsource.ReadCycleContinuing(ctx, c.source, c.repos, to.Add(-ciHealthRecentWindow), to, prior)
	cycle = c.queue.Observe(cycle)
	if err != nil || ctx.Err() != nil || cycle.State() == cihealthsource.CycleUnavailable {
		c.snapshot.Withdraw()
		c.disableHistory()
		return false
	}
	if c.publishCycle(ctx, cycle) != nil {
		c.snapshot.Withdraw()
		c.disableHistory()
		return false
	}
	if next != nil && c.source.LifetimeActive() && ctx.Err() == nil {
		*next = cycle.ActiveContinuation()
	}
	// Optional storage is not the now-view source. Its failure does not turn
	// freshly read timing into old disk data or change the read cadence.
	return true
}

// publishCycle writes one live timing publication and, for an observed cycle
// with the separately opted-in retained history, appends exactly reviewed
// durable facts. With the usage opt-in off, timing still publishes first. On
// persistence failure, publish plain timing and detach history and usage.
func (c *ciHealthRuntime) publishCycle(ctx context.Context, cycle cihealthsource.Cycle) error {
	return c.publishCycleWithPersistence(ctx, cycle, (*cihealthsource.BackgroundCycleHistory).PersistCycle)
}

func (c *ciHealthRuntime) publishCycleWithPersistence(ctx context.Context, cycle cihealthsource.Cycle, persist func(*cihealthsource.BackgroundCycleHistory, context.Context, cihealthsource.Cycle) (cihealthsource.HistoryCycleReceipt, error)) error {
	history := c.activeHistory()
	store := c.activeUsage()
	withUsage := store != nil && history != nil && cycle.State() == cihealthsource.CycleObserved
	if withUsage {
		// The usage display leases projections against the durable facts, so
		// the exact committed cycle must persist before it can be published.
		if _, err := persist(history, ctx, cycle); err != nil {
			// An error may leave a durable prefix. Never reuse this handle to
			// retry the observation, and do not delay plain timing for cleanup.
			history = nil
			withUsage = false
			defer c.disableHistory()
		}
	}
	var err error
	if withUsage {
		err = c.snapshot.PublishLiveTimingWithUsage(cycle, c.source, observeCycleJobUsage(ctx, history, store, cycle))
	} else {
		err = c.snapshot.PublishLiveTiming(cycle, c.source)
	}
	if err != nil {
		return err
	}
	if !withUsage && history != nil && cycle.State() == cihealthsource.CycleObserved {
		if _, err := persist(history, ctx, cycle); err != nil {
			c.disableHistory()
			return nil
		}
	}
	if history != nil && cycle.State() == cihealthsource.CycleObserved && c.hasHistoryTrends() {
		result, err := history.SummarizeObservedTrendsWithUsage(ctx, cycle, store)
		if err != nil || (result.Current() && c.snapshot.PublishRetainedTrends(result) != nil) {
			c.disableHistory()
		}
	}
	return nil
}

// ciHealthUsageJobsLimit mirrors the bounded display lease: one timing
// publication carries at most this many retained usage projections.
const ciHealthUsageJobsLimit = 32

// observeCycleJobUsage leases retained usage projections for the exact jobs
// of one already committed observed cycle. Every candidate carries its own
// freshness proof; an empty result leaves ordinary timing publication.
func observeCycleJobUsage(ctx context.Context, history *cihealthsource.BackgroundCycleHistory, store *cihealth.UsageAttachmentStore, cycle cihealthsource.Cycle) []cihealthsource.ObservedJobUsage {
	out := make([]cihealthsource.ObservedJobUsage, 0, ciHealthUsageJobsLimit)
	for _, fact := range cycle.Facts() {
		for _, job := range fact.Jobs {
			if len(out) >= ciHealthUsageJobsLimit {
				return out
			}
			if usage, ok := history.ObserveJobUsage(ctx, cycle, store, job.Key); ok {
				out = append(out, usage)
			}
		}
	}
	return out
}

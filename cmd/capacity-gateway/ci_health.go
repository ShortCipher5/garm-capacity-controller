package main

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/workflowevidence"
)

var errCIHealthConfiguration = errors.New("CI health timing configuration unavailable")

type ciHealthConfiguration struct {
	WorkflowEvidence *workflowevidence.Config               `json:"workflow_evidence,omitempty"`
	Repositories     []demandobserver.CIHealthRepositoryPin `json:"repositories"`
	History          *ciHealthHistoryConfiguration          `json:"history,omitempty"`
	Usage            *ciHealthUsageConfiguration            `json:"usage,omitempty"`
}

func validateCIHealthConfiguration(c configuration) error {
	if validateWorkflowEvidenceConfig(c) != nil || c.EnableCIWorkflowResources && !c.EnableCIHealthHistory {
		return errCIHealthConfiguration
	}
	if c.CIHealth == nil && !c.EnableCIHealth && !c.EnableCIHealthHistory && !c.EnableCIHealthUsage {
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
	source   *demandobserver.CIHealthSource
	snapshot *adminview.CIHealthSnapshot
	sizing   *adminview.CISizingSnapshot
	// The independently owned reader is attached before this runtime starts.
	resourceSource atomic.Pointer[workflowResourceOwner]
	resourceBusy   atomic.Bool
	repos          []string
	// Optional owner-supplied history; ordinary timing construction never opens it.
	historyMu       sync.Mutex
	history         *cihealthsource.BackgroundCycleHistory
	historyDisabled bool
	historyTrends   bool
	// Optional reviewed retained job-usage sidecar; it is constructed only
	// behind the separate usage opt-in and never collects or initializes.
	usageMu sync.Mutex
	usage   *cihealth.UsageAttachmentStore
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
	runtime := &ciHealthRuntime{source: source, snapshot: snapshot, repos: repos}
	if c.EnableCIWorkflowResources {
		runtime.sizing, err = adminview.NewCISizingSnapshot(approved)
		if err != nil {
			source.Close()
			return nil, errCIHealthConfiguration
		}
	}
	return runtime, nil
}

func (c *ciHealthRuntime) close() {
	c.sizing.Stop()
	c.snapshot.Stop()
	c.source.Close()
	c.closeUsage()
	c.disableHistory()
}

// attachUsage is a construction-time injection, never a settings action. It
// runs before the timing worker starts and the runtime owns closing.
func (c *ciHealthRuntime) attachUsage(store *cihealth.UsageAttachmentStore) {
	c.usageMu.Lock()
	c.usage = store
	c.usageMu.Unlock()
}

func (c *ciHealthRuntime) activeUsage() *cihealth.UsageAttachmentStore {
	c.usageMu.Lock()
	defer c.usageMu.Unlock()
	return c.usage
}

func (c *ciHealthRuntime) closeUsage() {
	c.usageMu.Lock()
	store := c.usage
	c.usage = nil
	c.usageMu.Unlock()
	if store != nil {
		_ = store.Close()
	}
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
	c.resourceSource.Store(nil)
	c.sizing.Withdraw()
	history := c.history
	c.historyMu.Unlock()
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
	defer c.sizing.Withdraw()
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

func (c *ciHealthRuntime) runCycleContinuing(ctx context.Context, next **cihealthsource.ActiveContinuation) bool {
	var prior *cihealthsource.ActiveContinuation
	if next != nil {
		prior, *next = *next, nil
	}
	to := time.Now().UTC().Truncate(time.Second)
	cycle, err := cihealthsource.ReadCycleContinuing(ctx, c.source, c.repos, to.Add(-ciHealthRecentWindow), to, prior)
	if err != nil || ctx.Err() != nil || cycle.State() == cihealthsource.CycleUnavailable {
		c.snapshot.Withdraw()
		c.disableHistory()
		return false
	}
	if c.publishCycle(ctx, cycle) != nil {
		c.snapshot.Withdraw()
		c.sizing.Withdraw()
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
// durable facts. With the usage opt-in off the order and failure behavior are
// unchanged: timing publishes first, storage never blocks the now-view, and a
// storage failure only detaches optional history.
func (c *ciHealthRuntime) publishCycle(ctx context.Context, cycle cihealthsource.Cycle) error {
	history := c.activeHistory()
	store := c.activeUsage()
	withUsage := store != nil && history != nil && cycle.State() == cihealthsource.CycleObserved
	if withUsage {
		// The usage display leases projections against the durable facts, so
		// the exact committed cycle must persist before it can be published.
		if _, err := history.PersistCycle(ctx, cycle); err != nil {
			c.sizing.Withdraw()
			c.disableHistory()
			withUsage = false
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
		if _, err := history.PersistCycle(ctx, cycle); err != nil {
			c.sizing.Withdraw()
			c.disableHistory()
		}
	}
	if history != nil && cycle.State() == cihealthsource.CycleObserved && c.hasHistoryTrends() {
		result, err := history.SummarizeObservedTrends(ctx, cycle)
		if err != nil || (result.Current() && c.snapshot.PublishRetainedTrends(result) != nil) {
			c.sizing.Withdraw()
			c.disableHistory()
		} else {
			c.publishWorkflowResources(ctx, result)
		}
	}
	if cycle.State() != cihealthsource.CycleObserved {
		c.sizing.Withdraw()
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

//go:build linux

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type jobUsageDirectory struct {
	Path   string `json:"directory"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

func (d jobUsageDirectory) review() cihealth.HistoryDirectoryReview {
	return cihealth.HistoryDirectoryReview{Directory: d.Path, Device: d.Device, Inode: d.Inode}
}

type writerJobUsageConfig struct {
	Dashboard     writerJobUsageDashboardConfig          `json:"dashboard"`
	GitHubConfig  string                                 `json:"github_config"`
	Repositories  []demandobserver.CIHealthRepositoryPin `json:"repositories"`
	History       jobUsageDirectory                      `json:"history"`
	HistoryDigest string                                 `json:"history_digest"`
	Workflows     []jobUsageWorkflow                     `json:"workflows"`
	Usage         jobUsageDirectory                      `json:"usage"`
}

type jobUsageWorkflow struct {
	Repository int64 `json:"repository_id"`
	Workflow   int64 `json:"workflow_id"`
	Revision   int64 `json:"revision"`
	Checkpoint int64 `json:"checkpoint"`
}

func (cfg writerJobUsageConfig) withLifecycle(common *writerJobLifecycleConfig) writerJobUsageConfig {
	if common != nil && cfg.GitHubConfig == "" && len(cfg.Repositories) == 0 {
		cfg.GitHubConfig = common.GitHubConfig
		cfg.Repositories = common.Repositories
	}
	return cfg
}

func (cfg writerJobUsageConfig) valid() bool {
	if !cfg.Dashboard.valid() || cfg.GitHubConfig == "" || len(cfg.Repositories) == 0 || len(cfg.Repositories) > 4 ||
		len(cfg.Workflows) == 0 || len(cfg.Workflows) > 64 || !isHex32(cfg.HistoryDigest) ||
		!cfg.History.review().Valid() || !cfg.Usage.review().Valid() ||
		cfg.History.Device == cfg.Usage.Device && cfg.History.Inode == cfg.Usage.Inode {
		return false
	}
	repos := make(map[int64]bool, len(cfg.Repositories))
	for _, repo := range cfg.Repositories {
		if repo.GitHubID <= 0 || repo.GarmID == "" || repos[repo.GitHubID] {
			return false
		}
		repos[repo.GitHubID] = true
	}
	seen := make(map[[2]int64]bool, len(cfg.Workflows))
	for _, w := range cfg.Workflows {
		key := [2]int64{w.Repository, w.Workflow}
		if !repos[w.Repository] || w.Workflow <= 0 || w.Revision < 0 || w.Checkpoint < 0 ||
			w.Revision == 0 && w.Checkpoint != 0 || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

type writerJobUsage struct {
	store              *admission.SQLiteStore
	generation         uint64
	authority          string
	source             *demandobserver.CIHealthSource
	repos              []string
	snapshot           *adminview.CIHealthSnapshot
	timing             *cihealthsource.BackgroundCycleHistory
	sidecar            *cihealth.UsageAttachmentStore
	collector          *cihealthsource.BoundedUsageWorker
	sourceGARM         *garmapi.DemandClient
	scopes             map[string]garmapi.ManagedRunningRegistrationScope
	owners             map[string]*nativecontrol.CounterWindowClient
	observer           *jobobserver.Service
	life               context.Context
	cancel             context.CancelFunc
	done               chan struct{}
	cycle              sync.Mutex
	queue              cihealthsource.QueueSightings
	historyUnavailable atomic.Bool
}

func openWriterJobUsage(parent context.Context, writer *tier1writer.Server, cfg writerServeConfig, input writerJobLifecycleConfig) (*writerJobUsage, error) {
	if cfg.JobUsage == nil || !cfg.JobUsage.withLifecycle(&input).valid() {
		return nil, errConfig
	}
	config := cfg.JobUsage.withLifecycle(&input)
	store := writer.Store()
	active, authority, err := store.LookupTier1Activation(parent)
	if err != nil || authority.Status != "active" {
		return nil, errConfig
	}
	source, err := openWriterLifecycleSource(input)
	if err != nil {
		return nil, errConfig
	}
	life, cancel := context.WithCancel(parent)
	u := &writerJobUsage{store: store, generation: authority.Generation, authority: authority.AuthorityID,
		source: source, life: life, cancel: cancel, done: make(chan struct{})}
	ok := false
	defer func() {
		if !ok {
			close(u.done)
			u.Close()
		}
	}()
	if err := u.loadRoutes(parent, cfg, active.Spec); err != nil {
		return nil, err
	}
	approved := make([]adminview.CIHealthRepository, 0, len(config.Repositories))
	for _, repo := range u.source.Repositories() {
		approved = append(approved, adminview.CIHealthRepository{Source: u.source.SourceID(), RepositoryID: repo.GitHubID})
		u.repos = append(u.repos, repo.GarmID)
	}
	u.snapshot, err = adminview.NewCIHealthSnapshot(approved)
	if err != nil {
		return nil, err
	}
	if err := u.openHistory(parent, config); err != nil {
		return nil, err
	}
	u.collector = cihealthsource.NewBoundedUsageWorker(life, 0, nil)
	if u.observer.SetExactUsageCompletionHook(life, u.submit) != nil {
		return nil, errConfig
	}
	stopObserver, err := u.observer.StartBoundTier1(life, u.authority)
	if err != nil {
		u.observer.CloseUsageBridge()
		return nil, errConfig
	}
	ok = true
	go u.run(stopObserver)
	return u, nil
}

func (u *writerJobUsage) loadRoutes(ctx context.Context, cfg writerServeConfig, enrolled admission.Tier1ActivationSpec) error {
	profiles, err := u.store.CurrentBrokerPoolProfiles(ctx)
	if err != nil {
		return err
	}
	routes, err := verifiedWriterLifecycleRoutes(cfg, enrolled, profiles, u.source.Repositories())
	if err != nil {
		return err
	}
	var providers, repositoryIDs []string
	var owners []jobobserver.Owner
	u.scopes = make(map[string]garmapi.ManagedRunningRegistrationScope)
	u.owners = make(map[string]*nativecontrol.CounterWindowClient)
	for _, route := range routes {
		scope, profile, pin := route.scope, route.profile, route.pin
		providers = append(providers, scope.Authority.ProviderName)
		repositoryIDs = append(repositoryIDs, scope.RepositoryID)
		u.scopes[scope.PoolID] = garmapi.ManagedRunningRegistrationScope{SourceIdentity: profile.SourceIdentity, RepositoryID: scope.RepositoryID,
			PoolID: scope.PoolID, ProviderName: scope.Authority.ProviderName, ControllerID: cfg.Controller, OwnershipFingerprint: profile.PoolFingerprint}
		if u.owners[pin.DomainID] != nil {
			continue
		}
		owner, err := route.owner(cfg.Controller)
		if err != nil {
			return err
		}
		counter, err := nativecontrol.NewCounterWindowClient(owner.Connection)
		if err != nil {
			return err
		}
		u.owners[pin.DomainID] = counter
		owners = append(owners, owner)
	}
	trust, err := securefiles.LoadTLS(cfg.Garm.TLS)
	if err != nil {
		return err
	}
	slices.Sort(providers)
	slices.Sort(repositoryIDs)
	u.sourceGARM, err = garmapi.NewManagedDemand(cfg.Garm.Endpoint, cfg.Garm.ProxyServerKeyPin, cfg.Controller,
		trust, slices.Compact(providers), slices.Compact(repositoryIDs))
	if err != nil {
		return err
	}
	u.observer, err = u.source.BindTier1JobObserver(u.store, u.generation, owners, writerJobLifecycleInterval, writerJobLifecycleLookback)
	return err
}

func (u *writerJobUsage) openHistory(ctx context.Context, cfg writerJobUsageConfig) error {
	root, err := cihealth.OpenReviewedHistoryDirectory(ctx, cfg.History.review())
	if err != nil {
		return err
	}
	defer root.Close()
	var digest [32]byte
	if _, err := hex.Decode(digest[:], []byte(cfg.HistoryDigest)); err != nil {
		return errConfig
	}
	expected := make([]cihealthsource.HistoryExpectation, 0, len(cfg.Workflows))
	for _, workflow := range cfg.Workflows {
		expected = append(expected, cihealthsource.HistoryExpectation{
			Scope:  cihealth.HistoryScope{Source: u.source.SourceID(), RepositoryID: workflow.Repository, WorkflowID: workflow.Workflow},
			Cursor: cihealth.HistoryCursor{Revision: workflow.Revision, Checkpoint: workflow.Checkpoint},
		})
	}
	history, exact, err := cihealthsource.ReopenReviewedCycleHistory(ctx, u.source, root, digest, expected)
	if err != nil {
		return err
	}
	bound := false
	defer func() {
		if !bound {
			_ = history.Close()
		}
	}()
	sidecar, err := cihealth.OpenReviewedHistoryDirectory(ctx, cfg.Usage.review())
	if err != nil {
		return err
	}
	defer sidecar.Close()
	u.sidecar, err = history.OpenQualifiedUsageAttachments(ctx, sidecar)
	if err != nil {
		return err
	}
	u.timing, err = history.BindBackgroundWithTrends(u.source, exact)
	bound = err == nil
	return err
}

func (u *writerJobUsage) authorityState(ctx context.Context) error {
	if err := u.life.Err(); err != nil {
		return err
	}
	return u.observer.CheckBoundTier1(ctx, u.authority)
}

func (u *writerJobUsage) current(ctx context.Context) bool {
	return u.authorityState(ctx) == nil
}

// An unreadable authority withdraws publication but does not kill the
// mandatory lifecycle reader. Only a positive fence may retire the wrapper.
func checkWriterUsagePublication(err error, withdraw, retire func()) bool {
	if err == nil {
		return true
	}
	withdraw()
	if errors.Is(err, jobobserver.ErrBoundWriterWithdrawn) {
		retire()
	}
	return false
}

func (u *writerJobUsage) watchWriterFence(recovered chan<- struct{}) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	wasUnknown := false
	for {
		select {
		case <-u.life.Done():
			return
		case <-ticker.C:
			active := checkWriterUsagePublication(u.authorityState(u.life), u.snapshot.Withdraw, u.cancel)
			if active && wasUnknown {
				select {
				case recovered <- struct{}{}:
				default:
				}
			}
			wasUnknown = !active
		}
	}
}

func (u *writerJobUsage) run(stopObserver func()) {
	defer close(u.done)
	defer u.snapshot.Withdraw()
	fenceDone := make(chan struct{})
	recovered := make(chan struct{}, 1)
	go func() {
		defer close(fenceDone)
		u.watchWriterFence(recovered)
	}()
	defer func() {
		u.cancel()
		<-fenceDone
		stopObserver()
		u.observer.CloseUsageBridge()
	}()
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-u.life.Done():
			return
		case <-recovered:
			timer.Reset(0)
		case <-timer.C:
			if checkWriterUsagePublication(u.authorityState(u.life), u.snapshot.Withdraw, u.cancel) {
				u.publish(u.life)
				timer.Reset(time.Minute)
			} else {
				timer.Reset(time.Second)
			}
		}
	}
}

func (u *writerJobUsage) publish(ctx context.Context) bool {
	u.cycle.Lock()
	defer u.cycle.Unlock()
	if !u.current(ctx) {
		u.snapshot.Withdraw()
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	end := time.Now().UTC().Truncate(time.Second)
	cycle, err := cihealthsource.ReadCycle(ctx, u.source, u.repos, end.Add(-24*time.Hour), end)
	cycle = u.queue.Observe(cycle)
	if err != nil || cycle.State() == cihealthsource.CycleUnavailable || !u.current(ctx) {
		u.snapshot.Withdraw()
		return false
	}
	return u.publishUsageCycle(ctx, cycle, u.current)
}

// publishUsageCycle returns whether the full cycle advanced the reviewed
// history, so the completion collector only retries against a committed
// sample. Read-only timing can remain available without that advancement.
func (u *writerJobUsage) publishUsageCycle(ctx context.Context, cycle cihealthsource.Cycle, current func(context.Context) bool) bool {
	plainTiming := func() bool {
		if !current(ctx) || u.snapshot.PublishLiveTiming(cycle, u.source) != nil {
			u.snapshot.Withdraw()
		}
		return false
	}
	if cycle.State() == cihealthsource.CyclePartial || u.historyUnavailable.Load() {
		return plainTiming()
	}
	if _, err := u.timing.PersistCycle(ctx, cycle); err != nil {
		// A failed commit may leave a durable prefix. Require renewed review
		// for optional storage while the mandatory lifecycle keeps polling.
		u.historyUnavailable.Store(true)
		return plainTiming()
	}
	if !current(ctx) {
		u.snapshot.Withdraw()
		return false
	}
	usage := make([]cihealthsource.ObservedJobUsage, 0, 32)
	for _, fact := range cycle.Facts() {
		for _, job := range fact.Jobs {
			if len(usage) < cap(usage) {
				// The acquisition deadline ends after this call. Serve the
				// checked observation under the writer lifetime and its own
				// shorter source and sidecar leases.
				if proof, ok := u.timing.ObserveJobUsage(u.life, cycle, u.sidecar, job.Key); ok {
					usage = append(usage, proof)
				}
			}
		}
	}
	if !current(ctx) || u.snapshot.PublishLiveTimingWithUsage(cycle, u.source, usage) != nil {
		u.snapshot.Withdraw()
		return false
	}
	trends, err := u.timing.SummarizeObservedTrendsWithUsage(u.life, cycle, u.sidecar)
	if !current(ctx) {
		u.snapshot.Withdraw()
		return false
	}
	if err == nil && trends.Current() {
		_ = u.snapshot.PublishRetainedTrends(trends)
	}
	return true
}

func (u *writerJobUsage) submit(event jobobserver.ExactCompletionUsageEvent) bool {
	scope, exists := u.scopes[event.Binding.Instance.Pool]
	owner := u.owners[event.Binding.DomainID]
	if u.historyUnavailable.Load() || !exists || scope.RepositoryID != event.Binding.Instance.Repository || owner == nil || event.Release == nil || event.Ctx == nil {
		return false
	}
	return u.collector.TrySubmit(event.Ctx, func(ctx context.Context) cihealth.UsageOmissionReason {
		defer event.Release()
		if u.historyUnavailable.Load() || !u.current(ctx) {
			return cihealth.UsageOmissionCollectionUnavailable
		}
		req := cihealthsource.RemoteOwnerUsageRequest{Owner: owner, Ledger: u.store,
			Registration: event.Registration, Completion: event.Completion}
		result := u.timing.CollectRemoteProviderJobUsage(ctx, u.sidecar, scope, u.sourceGARM,
			event.Job, event.Binding.Instance.ID, event.PageNumber, req)
		if result == cihealth.UsageOmissionCollectionUnavailable && event.Registration.Current() &&
			u.publish(ctx) && u.current(ctx) {
			result = u.timing.CollectRemoteProviderJobUsage(ctx, u.sidecar, scope, u.sourceGARM,
				event.Job, event.Binding.Instance.ID, event.PageNumber, req)
		}
		if result == cihealth.UsageOmissionNone {
			u.publish(u.life)
		}
		return result
	})
}

func (u *writerJobUsage) Close() {
	u.cancel()
	<-u.done
	if u.collector != nil {
		u.collector.Close()
	}
	if u.snapshot != nil {
		u.snapshot.Stop()
	}
	if u.timing != nil {
		_ = u.timing.Close()
	}
	if u.sidecar != nil {
		_ = u.sidecar.Close()
	}
	if u.sourceGARM != nil {
		u.sourceGARM.Close()
	}
	u.source.Close()
}

//go:build linux

package main

import (
	"context"
	"encoding/hex"
	"slices"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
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
	store      *admission.SQLiteStore
	generation uint64
	authority  string
	source     *demandobserver.CIHealthSource
	repos      []string
	snapshot   *adminview.CIHealthSnapshot
	timing     *cihealthsource.BackgroundCycleHistory
	sidecar    *cihealth.UsageAttachmentStore
	collector  *cihealthsource.BoundedUsageWorker
	sourceGARM *garmapi.DemandClient
	scopes     map[string]garmapi.ManagedRunningRegistrationScope
	owners     map[string]*nativecontrol.CounterWindowClient
	observer   *jobobserver.Service
	life       context.Context
	cancel     context.CancelFunc
	done       chan struct{}
	cycle      sync.Mutex
}

func openWriterJobUsage(parent context.Context, writer *tier1writer.Server, cfg writerServeConfig) (*writerJobUsage, error) {
	if cfg.JobUsage == nil || !cfg.JobUsage.valid() {
		return nil, errConfig
	}
	config := *cfg.JobUsage
	store := writer.Store()
	active, authority, err := store.LookupTier1Activation(parent)
	if err != nil || authority.Status != "active" {
		return nil, errConfig
	}
	demand, err := demandobserver.Load(config.GitHubConfig)
	if err != nil {
		return nil, errConfig
	}
	source, err := demandobserver.NewCIHealthSource(demand, demandobserver.CIHealthInput{Enabled: true, Repositories: config.Repositories})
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
	if u.observer.SetExactUsageCompletionHook(life, u.submit) != nil || !u.current(parent) {
		return nil, errConfig
	}
	ok = true
	go u.run()
	return u, nil
}

func (u *writerJobUsage) loadRoutes(ctx context.Context, cfg writerServeConfig, enrolled admission.Tier1ActivationSpec) error {
	repos := map[string]string{}
	for _, r := range u.source.Repositories() {
		repos[r.GarmID] = "https://" + r.Host + "/" + r.Owner + "/" + r.Name
	}
	profiles, err := u.store.CurrentBrokerPoolProfiles(ctx)
	if err != nil {
		return err
	}
	var providers, repositoryIDs []string
	var owners []jobobserver.Owner
	pins := make(map[string]admission.Tier1OwnerIdentityPin, len(enrolled.Owners))
	for _, owner := range enrolled.Owners {
		pins[owner.Host] = owner
	}
	u.scopes = make(map[string]garmapi.ManagedRunningRegistrationScope)
	u.owners = make(map[string]*nativecontrol.CounterWindowClient)
	covered := map[string]bool{}
	for _, scope := range enrolled.Scopes {
		githubURL, selected := repos[scope.RepositoryID]
		if !selected {
			continue
		}
		pool, configured := cfg.Pools[scope.PoolID]
		profile, found := profiles[scope.PoolID]
		host, matched := pool.Hosts[scope.Host]
		pin := pins[scope.Host]
		if !configured || !found || !matched || pool.GitHubURL != githubURL || profile.Repository != scope.RepositoryID ||
			profile.Authority != scope.Authority || !isHex32(profile.SourceIdentity) || !isHex32(profile.PoolFingerprint) ||
			len(profile.Domains) != 1 || profile.Domains[0].Host != scope.Host ||
			profile.Domains[0].Sequence != pin.DomainBindingSequence || profile.Domains[0].DomainID != pin.DomainID ||
			profile.Domains[0].PolicyDigest != pin.PolicyDigest {
			return errConfig
		}
		covered[scope.RepositoryID] = true
		providers = append(providers, scope.Authority.ProviderName)
		repositoryIDs = append(repositoryIDs, scope.RepositoryID)
		u.scopes[scope.PoolID] = garmapi.ManagedRunningRegistrationScope{
			SourceIdentity: profile.SourceIdentity, RepositoryID: scope.RepositoryID, PoolID: scope.PoolID,
			ProviderName: scope.Authority.ProviderName, ControllerID: cfg.Controller, OwnershipFingerprint: profile.PoolFingerprint,
		}
		if u.owners[pin.DomainID] != nil {
			continue
		}
		policy, err := nativeapi.NewPolicy(host.Policy)
		if err != nil || policy.DomainID() != pin.DomainID || policy.Digest() != pin.PolicyDigest {
			return errConfig
		}
		tls, err := securefiles.LoadTLS(host.OwnerTLS)
		if err != nil {
			return err
		}
		connection := nativeidentity.Configuration{Endpoint: host.OwnerEndpoint, TLS: tls,
			OwnerClientLeaf: pin.OwnerClientLeaf, OwnerServerLeaf: pin.OwnerServerLeaf,
			DomainID: pin.DomainID, PolicyDigest: pin.PolicyDigest,
			ExpectedOwnerEpoch: host.ExpectedOwnerEpoch, ExpectedOwnerScope: host.ExpectedOwnerScope}
		counter, err := nativecontrol.NewCounterWindowClient(connection)
		if err != nil {
			return err
		}
		u.owners[pin.DomainID] = counter
		owners = append(owners, jobobserver.Owner{Policy: policy, Connection: connection})
	}
	if len(covered) != len(repos) {
		return errConfig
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
	u.observer, err = u.source.BindTier1JobObserver(u.store, u.generation, owners, 15*time.Second, 24*time.Hour)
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

func (u *writerJobUsage) current(ctx context.Context) bool {
	if u.life.Err() != nil || ctx.Err() != nil {
		return false
	}
	_, current, err := u.store.LookupTier1Activation(ctx)
	return err == nil && current.Status == "active" && current.Generation == u.generation && current.AuthorityID == u.authority
}

func (u *writerJobUsage) watchWriterFence() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-u.life.Done():
			return
		case <-ticker.C:
			probe, cancel := context.WithTimeout(u.life, 2*time.Second)
			active := u.current(probe)
			cancel()
			if !active {
				u.snapshot.Withdraw()
				u.cancel()
				return
			}
		}
	}
}

func (u *writerJobUsage) run() {
	defer close(u.done)
	defer u.snapshot.Withdraw()
	fenceDone := make(chan struct{})
	go func() {
		defer close(fenceDone)
		u.watchWriterFence()
	}()
	observerDone := make(chan struct{})
	go func() {
		defer close(observerDone)
		_ = u.observer.Run(u.life)
	}()
	defer func() {
		u.cancel()
		<-fenceDone
		<-observerDone
		u.observer.CloseUsageBridge()
	}()
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-u.life.Done():
			return
		case <-timer.C:
			if !u.current(u.life) {
				return
			}
			u.publish(u.life)
			timer.Reset(time.Minute)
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
	if err != nil || cycle.State() != cihealthsource.CycleObserved {
		u.snapshot.Withdraw()
		return false
	}
	if _, err := u.timing.PersistCycle(ctx, cycle); err != nil || !u.current(ctx) {
		u.snapshot.Withdraw()
		return false
	}
	usage := make([]cihealthsource.ObservedJobUsage, 0, 32)
	for _, fact := range cycle.Facts() {
		for _, job := range fact.Jobs {
			if len(usage) < cap(usage) {
				if proof, ok := u.timing.ObserveJobUsage(ctx, cycle, u.sidecar, job.Key); ok {
					usage = append(usage, proof)
				}
			}
		}
	}
	trends, err := u.timing.SummarizeObservedTrendsWithUsage(ctx, cycle, u.sidecar)
	if err != nil || !u.current(ctx) || u.snapshot.PublishLiveTimingWithUsage(cycle, u.source, usage) != nil ||
		trends.Current() && u.snapshot.PublishRetainedTrends(trends) != nil {
		u.snapshot.Withdraw()
		return false
	}
	return true
}

func (u *writerJobUsage) submit(event jobobserver.ExactCompletionUsageEvent) bool {
	scope, exists := u.scopes[event.Binding.Instance.Pool]
	owner := u.owners[event.Binding.DomainID]
	if !exists || scope.RepositoryID != event.Binding.Instance.Repository || owner == nil || event.Release == nil || event.Ctx == nil {
		return false
	}
	return u.collector.TrySubmit(event.Ctx, func(ctx context.Context) cihealth.UsageOmissionReason {
		defer event.Release()
		if !u.current(ctx) {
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

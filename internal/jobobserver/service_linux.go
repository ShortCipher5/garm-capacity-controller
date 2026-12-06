//go:build linux

// Package jobobserver performs positive authenticated lifecycle reads and durable
// correlation. No absence, network receipt or job result authorizes deletion.
package jobobserver

import (
	"context"
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"sync"
	"time"
)

var ErrConfiguration = errors.New("job observer unavailable; retain unresolved lineage and charge")

type Owner struct {
	Connection nativeidentity.Configuration
	Policy     nativeapi.Policy
}
type Configuration struct {
	Store        *admission.SQLiteStore
	GitHub       *demandrepair.GitHubClient
	Repositories []demandrepair.Repository
	// Non-nil enables exact completion for every configured repository. A
	// missing, unknown or unpinned repository is an error, not a legacy fallback.
	ExactRepositoryIDs map[string]int64
	Owners             []Owner
	Lookback, Interval time.Duration
	WriterGeneration   uint64
}
type Service struct {
	statusMu           sync.RWMutex
	status             Status
	mu                 sync.Mutex
	store              *admission.SQLiteStore
	github             *demandrepair.GitHubClient
	exactGitHub        *demandrepair.CIHealthSource
	repos              map[string]demandrepair.Repository
	owners             map[string]Owner
	lookback, interval time.Duration
	writerGeneration   uint64
	after              string
	usage              *usageLifecycleTracker
}
type Status struct {
	At         time.Time
	Result     Result
	Incomplete bool
}

func (s *Service) Latest() Status {
	if s == nil {
		return Status{Incomplete: true}
	}
	s.statusMu.RLock()
	defer s.statusMu.RUnlock()
	return s.status
}

type Result struct{ Examined, JobsRecorded, RootFencesRecorded, Unresolved int }

func New(c Configuration) (*Service, error) {
	if c.Store == nil || c.GitHub == nil || len(c.Repositories) == 0 || len(c.Owners) == 0 || c.Lookback < time.Minute || c.Lookback > 31*24*time.Hour || c.Interval < time.Second {
		return nil, ErrConfiguration
	}
	if c.Store.ActiveTier1WriterBound() != (c.WriterGeneration != 0) || c.WriterGeneration != 0 && len(c.ExactRepositoryIDs) == 0 {
		return nil, ErrConfiguration
	}
	s := &Service{store: c.Store, github: c.GitHub, writerGeneration: c.WriterGeneration, repos: map[string]demandrepair.Repository{}, owners: map[string]Owner{}, lookback: c.Lookback, interval: c.Interval}
	for _, r := range c.Repositories {
		if r.GarmID == "" || r.Host == "" || r.Owner == "" || r.Name == "" {
			return nil, ErrConfiguration
		}
		if _, ok := s.repos[r.GarmID]; ok {
			return nil, ErrConfiguration
		}
		s.repos[r.GarmID] = r
	}
	var err error
	s.exactGitHub, err = exactSource(c.GitHub, c.Repositories, c.ExactRepositoryIDs)
	if err != nil {
		return nil, err
	}
	for _, o := range c.Owners {
		if !o.Policy.Protected() || o.Connection.DomainID != o.Policy.DomainID() || o.Connection.PolicyDigest != o.Policy.Digest() {
			return nil, ErrConfiguration
		}
		if _, ok := s.owners[o.Connection.DomainID]; ok {
			return nil, ErrConfiguration
		}
		var e error
		o.Connection.TLS, e = freezeTLS(o.Connection.TLS)
		if e != nil {
			return nil, e
		}
		s.owners[o.Connection.DomainID] = o
	}
	return s, nil
}

// exactSource uses the same credential-owning client as the existing discovery
// reader. The numeric IDs come from explicitly reviewed deployment enrollment.
func exactSource(client *demandrepair.GitHubClient, repositories []demandrepair.Repository, ids map[string]int64) (*demandrepair.CIHealthSource, error) {
	if ids == nil {
		return nil, nil
	}
	if len(ids) == 0 || len(ids) != len(repositories) {
		return nil, ErrConfiguration
	}
	enrolled := make([]demandrepair.CIRepository, 0, len(repositories))
	for _, repo := range repositories {
		if ids[repo.GarmID] <= 0 {
			return nil, ErrConfiguration
		}
		enrolled = append(enrolled, demandrepair.CIRepository{Repository: repo, GitHubID: ids[repo.GarmID]})
	}
	source, err := demandrepair.NewCIHealthSource(client, enrolled)
	if err != nil {
		return nil, ErrConfiguration
	}
	return source, nil
}

func (s *Service) observeJob(ctx context.Context, repo demandrepair.Repository, b admission.NativeRunnerBinding, jobID int64) (demandrepair.JobLifecycleObservation, error) {
	if s.exactGitHub != nil {
		return s.exactGitHub.ResolveExactRunnerCompletion(ctx, repo.GarmID, jobID, b.Runner.RunnerID, b.Runner.Name)
	}
	return s.github.ObserveExactJob(ctx, repo, jobID)
}

// Run retries durable unknown records. Cancellation never changes accounting.
// The in-memory page cursor is fairness only, never a completion checkpoint.
func (s *Service) Run(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrConfiguration
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			_, _ = s.Cycle(ctx)
			timer.Reset(s.interval)
		}
	}
}
func (s *Service) Cycle(ctx context.Context) (Result, error) {
	return s.cycle(ctx, nil)
}

func (s *Service) cycle(ctx context.Context, checkWriter func(context.Context) error) (result Result, err error) {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return Result{}, ErrConfiguration
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		s.statusMu.Lock()
		s.status = Status{At: time.Now().UTC(), Result: result, Incomplete: err != nil || result.Unresolved > 0}
		s.statusMu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if checkWriter != nil {
		if err := checkWriter(ctx); err != nil {
			return Result{}, err
		}
	}
	bindings, e := s.store.NativeRunnerBindings(ctx, s.after, 64)
	if e != nil {
		return Result{}, e
	}
	if len(bindings) == 0 {
		s.after = ""
		return Result{}, nil
	}
	out := Result{}
	type discovery struct {
		jobs []demandrepair.Job
		err  error
	}
	found := map[string]discovery{}
	for _, b := range bindings {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		out.Examined++
		previous := s.after
		s.after = b.PermitID
		repo, ok := s.repos[b.Instance.Repository]
		owner, owned := s.owners[b.DomainID]
		if !ok || !owned || b.Runner.GitHubURL != "https://"+repo.Host+"/"+repo.Owner+"/"+repo.Name || owner.Policy.Digest() != b.PolicyDigest {
			out.Unresolved++
			continue
		}
		// A historical root receipt is not reread as live fencing authority.
		if _, err := s.store.LookupNativeRootFence(ctx, b.PermitID); err == nil {
			s.usage.forgetPermit(b.PermitID)
			continue
		}
		history, err := s.store.NativeJobHistory(ctx, b.PermitID)
		if err != nil {
			out.Unresolved++
			continue
		}
		historicalCompletion := false
		var candidates []int64
		for _, j := range history {
			historicalCompletion = historicalCompletion || j.Observation.Status == "completed"
			if len(candidates) == 0 || candidates[len(candidates)-1] != j.Observation.JobID {
				candidates = append(candidates, j.Observation.JobID)
			}
		}
		// In strict mode an uncorroborated legacy terminal row cannot substitute
		// for the current exact join. Existing root records stay historical.
		completed := historicalCompletion && s.exactGitHub == nil
		if !completed && len(candidates) == 0 {
			d, exists := found[repo.GarmID]
			if !exists {
				now := time.Now().UTC()
				d.jobs, d.err = s.github.Read(ctx, repo, now.Add(-s.lookback), now)
				found[repo.GarmID] = d
			}
			if d.err != nil {
				out.Unresolved++
				continue
			}
			for _, j := range d.jobs {
				if j.Status == "in_progress" || j.Status == "completed" {
					candidates = append(candidates, j.ID)
				}
			}
		}
		if !completed {
			for _, id := range candidates {
				if s.exactGitHub != nil {
					res, receiptCtx, receiptCancel, err := s.observeExactCompletionForUsage(ctx, repo, b, id)
					if err != nil {
						s.observeActiveForUsage(ctx, repo, b, id)
						continue
					}
					observation := res.Lifecycle()
					r := observation.Record()
					if r.RunnerID != b.Runner.RunnerID || r.RunnerName != b.Runner.Name {
						if receiptCancel != nil {
							receiptCancel()
						}
						continue
					}
					if err = s.recordExactJob(ctx, b.PermitID, observation, checkWriter); err != nil {
						if receiptCancel != nil {
							receiptCancel()
						}
						if errors.Is(err, errBoundWriterUnknown) || errors.Is(err, ErrBoundWriterWithdrawn) {
							// Retry the interrupted page rather than consuming this permit.
							s.after = previous
							return out, err
						}
						continue
					}
					if !historicalCompletion {
						out.JobsRecorded++
					}
					s.emitExactCompletionForUsage(repo, b, owner, res, receiptCtx, receiptCancel)
					completed = r.Status == "completed"
					break
				}
				observation, err := s.observeJob(ctx, repo, b, id)
				if err != nil {
					continue
				}
				r := observation.Record()
				if r.RunnerID != b.Runner.RunnerID || r.RunnerName != b.Runner.Name {
					continue
				}
				if err = s.store.RecordNativeJob(ctx, b.PermitID, observation); err != nil {
					continue
				}
				if !historicalCompletion {
					out.JobsRecorded++
				}
				completed = r.Status == "completed"
				break
			}
		}
		if !completed {
			out.Unresolved++
			continue
		}
		if s.writerGeneration != 0 {
			// Active Tier 1 retirement retains ownership of physical fencing.
			continue
		}
		journal, err := nativeidentity.ObserveProtectedJournal(ctx, owner.Connection, b.PermitID)
		if err != nil {
			out.Unresolved++
			continue
		}
		if err = s.store.RecordNativeRootFence(ctx, journal, owner.Policy); err != nil {
			out.Unresolved++
			continue
		}
		out.RootFencesRecorded++
	}
	if len(bindings) < 64 {
		s.after = ""
	}
	return out, nil
}

// The installed collector always settles positive lifecycle evidence within
// its own writer generation. Legacy observation keeps its existing API.
func (s *Service) recordExactJob(ctx context.Context, permit string, observation demandrepair.JobLifecycleObservation, checkWriter func(context.Context) error) error {
	if checkWriter != nil {
		if err := checkWriter(ctx); err != nil {
			return err
		}
	}
	if s.writerGeneration != 0 {
		return s.store.RecordTier1NativeJob(ctx, s.writerGeneration, permit, observation)
	}
	return s.store.RecordNativeJob(ctx, permit, observation)
}

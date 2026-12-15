package adminview

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

// NewDirFleetSnapshots is restricted to a writer-owned, independently
// approved repository set. Ordinary dashboard snapshots remain fixed to
// their startup enrollment. HTTP reads still serve only pre-encoded data.
func NewDirFleetSnapshots(jobs *demandobserver.FleetJobSources) (*CIHealthSnapshot, *CISizingSnapshot, error) {
	current := func() []ciViewScope {
		reader := jobs.HistoryReader()
		if !reader.LifetimeActive() {
			return nil
		}
		var repos []CIHealthRepository
		for _, r := range reader.Repositories() {
			repos = append(repos, CIHealthRepository{Source: reader.SourceID(), RepositoryID: r.GitHubID})
		}
		scopes, _ := approvedCIScopes(repos)
		return scopes
	}
	if len(current()) == 0 {
		return nil, nil, ErrConfiguration
	}
	observed := func(c cihealthsource.Cycle) bool { return c.ObservedBy(jobs.HistoryReader()) }
	return &CIHealthSnapshot{scopes: current, dirCycle: observed, clock: time.Now, generation: &ciHealthGeneration{}},
		&CISizingSnapshot{scopes: current, dirReader: jobs.HistoryReader, clock: time.Now, generation: &ciSizingGeneration{}}, nil
}

// PublishDirFleetSizing binds even aggregate local history to the exact
// approved reader that supplied its roster. Re-enrollment retires that lease.
func (s *CISizingSnapshot) PublishDirFleetSizing(source *demandobserver.CIHealthSource, at time.Time, advisories []cihealth.JobSizingAdvisory) error {
	if s == nil || s.dirReader == nil || !source.LifetimeActive() || source != s.dirReader() {
		return ErrConfiguration
	}
	return s.publishCohorts(at, advisories, source.LifetimeActive)
}

type ciRecordedJob struct {
	GroupID  string               `json:"group_id,omitempty"`
	Timeline map[string]time.Time `json:"timeline,omitempty"`

	Assignment         *ciSpanView            `json:"start_to_assignment_record,omitempty"`
	Retirement         *ciSpanView            `json:"completion_record_to_release,omitempty"`
	Charged            *ciSpanView            `json:"placement_to_release,omitempty"`
	Cleanup            *ciSpanView            `json:"stop_to_release,omitempty"`
	Bootstrap          *ciSpanView            `json:"bootstrap_claim_to_receipt,omitempty"`
	Authorization      *ciSpanView            `json:"placement_to_create,omitempty"`
	CreateToStartClaim *ciSpanView            `json:"create_to_start_claim,omitempty"`
	Conclusion         cihealth.Conclusion    `json:"conclusion,omitempty"`
	Source             string                 `json:"source"`
	Repository         string                 `json:"repository_id"`
	Workflow           string                 `json:"workflow_id"`
	Run                string                 `json:"run_id"`
	Attempt            string                 `json:"attempt"`
	Job                string                 `json:"job_id"`
	ObservedAt         string                 `json:"observed_at"`
	StartedAt          string                 `json:"started_at"`
	CompletedAt        string                 `json:"completed_at,omitempty"`
	Execution          *ciSpanView            `json:"execution,omitempty"`
	Runner             string                 `json:"runner_id"`
	Server             string                 `json:"server"`
	Profile            string                 `json:"profile,omitempty"`
	Revision           string                 `json:"revision,omitempty"`
	CPU                string                 `json:"allocated_millicpu"`
	RAM                string                 `json:"allocated_ram_mib"`
	Disk               string                 `json:"allocated_disk_mib"`
	RunHandle          string                 `json:"run_link_handle,omitempty"`
	JobHandle          string                 `json:"job_link_handle,omitempty"`
	AllocationUsage    *cihealth.MeasuredWire `json:"measured_runner_allocation,omitempty"`
	FirstCounterAt     string                 `json:"first_sample_at,omitempty"`
	LastCounterAt      string                 `json:"last_sample_at,omitempty"`
}
type ciRecordedHistory struct {
	Expires time.Time       `json:"expires_at"`
	Jobs    []ciRecordedJob `json:"jobs"`
	Limited bool            `json:"selection_limited,omitempty"`
}

func (s *CIHealthSnapshot) PublishDirFleetTiming(ctx context.Context, cycle cihealthsource.Cycle, source *demandobserver.CIHealthSource, ledger *admission.SQLiteStore) error {
	if s == nil || !cycle.ObservedBy(source) {
		return ErrConfiguration
	}
	if err := s.PublishLiveTiming(cycle, source); err != nil {
		return err
	}
	// A partial scan may still contain complete exact attempts. Each workflow
	// must independently supply a live lease before any ledger read.
	partial := cycle.State() == cihealthsource.CyclePartial
	if (!partial && cycle.State() != cihealthsource.CycleObserved) || ledger == nil {
		return nil
	}
	// The current read remains available if history cannot be read or verified.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	repos := map[int64]demandrepair.CIRepository{}
	for _, r := range source.Repositories() {
		repos[r.GitHubID] = r
	}
	var checks []func() bool
	scopes := map[cihealth.TrendScope]bool{}
	at := cycle.ObservedAt()
	view := ciRecordedHistory{Limited: partial, Expires: at.Add(ciDisplayLifetime)}
	jobs := map[string]ciJobLinkTarget{}
	runs := map[string]ciRunLinkTarget{}
	facts := cycle.Facts()
	timingByJob := map[cihealth.JobKey]cihealth.JobFacts{}
	for _, attempt := range facts {
		for _, job := range attempt.Jobs {
			timingByJob[job.Key] = job
		}
	}
	for _, a := range facts {
		scope := cihealth.TrendScope{Source: a.Key.Source, RepositoryID: a.Key.RepositoryID, WorkflowID: a.Key.WorkflowID}
		if scopes[scope] {
			continue
		}
		scopes[scope] = true
		expiry, current, ok := cycle.WorkflowLease(source, a.Key)
		repo, enrolled := repos[scope.RepositoryID]
		if !ok || !enrolled {
			continue
		}
		rows, limited, err := ledger.GuardedDirJobHistory(ctx, scope, repo, at)
		if err != nil {
			return nil
		}
		if limited {
			view.Limited = true
		}
		if len(rows) == 0 {
			continue
		}
		checks = append(checks, current)
		if expiry.Before(view.Expires) {
			view.Expires = expiry
		}
		for _, row := range rows {
			if len(view.Jobs) >= 128 {
				view.Limited = true
				break
			}
			key := row.Job.Attempt
			job := ciRecordedJob{Timeline: row.Timeline, GroupID: row.GroupID, Source: key.Source, Repository: ciInt(key.RepositoryID), Workflow: ciInt(key.WorkflowID), Run: ciInt(key.RunID), Attempt: ciInt(key.Attempt),
				Job: ciInt(row.Job.JobID), ObservedAt: ciObservationTime(row.ObservedAt), StartedAt: ciObservationTime(row.StartedAt), CompletedAt: ciObservationTime(row.CompletedAt),
				Runner: ciInt(row.RunnerID), Server: row.Host, Profile: row.Profile, CPU: ciInt(row.Resources.CPU), RAM: ciInt(row.Resources.RAM), Disk: ciInt(row.Resources.Disk)}
			if timing, ok := timingByJob[row.Job]; ok && timing.Clock.StartedAt.Equal(row.StartedAt) {
				if !timing.QueuedAt.IsZero() && !timing.QueuedAt.After(row.StartedAt) {
					job.Timeline["queued_at"] = timing.QueuedAt.UTC()
				}
				if !timing.FirstQueuedObservedAt.IsZero() && !timing.FirstQueuedObservedAt.After(row.StartedAt) {
					job.Timeline["first_queued_observed_at"] = timing.FirstQueuedObservedAt.UTC()
				}
			}
			if row.Assignment != nil {
				job.Assignment = ciSpan(cihealth.Span{Basis: cihealth.ObservedEndpoints, Duration: *row.Assignment})
			}
			if row.Retirement != nil {
				job.Retirement = ciSpan(cihealth.Span{Basis: cihealth.ObservedEndpoints, Duration: *row.Retirement})
			}
			if row.Authorization != nil {
				job.Authorization = ciSpan(cihealth.Span{Basis: cihealth.ObservedEndpoints, Duration: *row.Authorization})
			}
			if row.Bootstrap != nil {
				job.Bootstrap = ciSpan(cihealth.Span{Basis: cihealth.ObservedEndpoints, Duration: *row.Bootstrap})
			}
			if row.Cleanup != nil {
				job.Cleanup = ciSpan(cihealth.Span{Basis: cihealth.ObservedEndpoints, Duration: *row.Cleanup})
			}
			if row.Charged != nil {
				job.Charged = ciSpan(cihealth.Span{Basis: cihealth.ObservedEndpoints, Duration: *row.Charged})
			}
			if row.CreateToStartClaim != nil {
				job.CreateToStartClaim = ciSpan(cihealth.Span{Basis: cihealth.ObservedEndpoints, Duration: *row.CreateToStartClaim})
			}
			if row.Usage != nil {
				job.AllocationUsage = row.Usage.MeasuredAllocationWire()
				job.FirstCounterAt = ciObservationTime(row.StartedAt.Add(row.Usage.Sampling.BeforeFirstSample))
				job.LastCounterAt = ciObservationTime(row.CompletedAt.Add(-row.Usage.Sampling.AfterLastSample))
			}
			if row.Revision > 0 {
				job.Revision = ciInt(row.Revision)
			}
			if !row.CompletedAt.IsZero() {
				job.Conclusion = cihealthsource.SourceConclusion(row.Conclusion)
				job.Execution = ciSpan(cihealth.Span{Basis: cihealth.ObservedEndpoints, Duration: row.CompletedAt.Sub(row.StartedAt)})
			}
			link, err := source.EnrolledRunLink(ctx, key.RepositoryID, key.RunID)
			if err == nil && link.Available() {
				runToken, err := newCIHandle()
				if err != nil {
					return nil
				}
				jobToken, err := newCIHandle()
				if err != nil {
					return nil
				}
				runURL := func() (string, bool) {
					if !current() {
						return "", false
					}
					u := link.URL()
					return u, u != "" && current()
				}
				runs[runToken] = ciRunLinkTarget{key, runURL}
				jobID := job.Job
				jobs[jobToken] = ciJobLinkTarget{row.Job, func() (string, bool) {
					u, ok := runURL()
					if !ok {
						return "", false
					}
					return u + "/job/" + jobID, true
				}}
				job.RunHandle, job.JobHandle = runToken, jobToken
			}
			view.Jobs = append(view.Jobs, job)
		}
	}
	if len(view.Jobs) == 0 || ctx.Err() != nil {
		return nil
	}
	// Older dashboards validate an exact schema. Both representations share
	// the same permissions, handles and display deadline.
	withTimeline, err := json.Marshal(view)
	if err != nil {
		return err
	}
	for i := range view.Jobs {
		view.Jobs[i].GroupID = ""
		view.Jobs[i].Timeline = nil
		j := &view.Jobs[i]
		j.Assignment, j.Retirement, j.Charged, j.Cleanup, j.Bootstrap, j.Authorization = nil, nil, nil, nil, nil, nil
	}
	withResults, err := json.Marshal(view)
	if err != nil {
		return err
	}
	for i := range view.Jobs {
		view.Jobs[i].Conclusion = cihealth.ConclusionUnknown
	}
	bytes, err := json.Marshal(view)
	if err != nil {
		return err
	}
	valid := func() bool { return !slices.ContainsFunc(checks, func(check func() bool) bool { return !check() }) }
	s.mu.Lock()
	defer s.mu.Unlock()
	now, stable := s.wallLocked()
	const field = `,"recorded_jobs":`
	if !stable || !s.latest.Equal(at) || len(s.body) == 0 || len(s.body)+len(bytes)+len(field) > maxCIResponseBytes || !now.Before(view.Expires) || !valid() {
		return nil
	}
	join := func(bytes []byte) []byte {
		if len(s.body)+len(bytes)+len(field) > maxCIResponseBytes {
			return nil
		}
		body := append([]byte{}, s.body[:len(s.body)-1]...)
		body = append(body, field...)
		body = append(body, bytes...)
		return append(body, '}')
	}
	s.recorded = ciUsageResponse{partial: partial, body: join(bytes), withResults: join(withResults), withTimeline: join(withTimeline), expires: view.Expires, current: valid}
	for k, v := range jobs {
		s.jobLinks[k] = v
	}
	for k, v := range runs {
		s.runLinks[k] = v
	}
	return nil
}

package adminview

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

const (
	maxDirSizingScopes       = 64
	maxDirSizingCohorts      = 16
	dirSizingCompletionFresh = 7 * 24 * time.Hour
)

type dirSizingCohortKey struct {
	scope    cihealth.TrendScope
	profile  string
	revision int64
}

// BuildDirFleetSizingAdvisories aggregates completed guarded-dir allocations
// executions per exact workflow, runner-size profile and immutable profile
// revision. Retries never inflate the primary sample count, changed profiles
// are never blended, and missing usage or risk evidence stays explicit.
// The result is strictly advisory and performs no settings or capacity write.
func BuildDirFleetSizingAdvisories(ctx context.Context, ledger *admission.SQLiteStore, source *demandobserver.CIHealthSource, scopes []cihealth.TrendScope, at time.Time) ([]cihealth.JobSizingAdvisory, error) {
	if ledger == nil || !source.LifetimeActive() || ctx == nil || ctx.Err() != nil || at.IsZero() || len(scopes) > maxDirSizingScopes {
		return nil, ErrConfiguration
	}
	at = at.UTC()
	repos := make(map[int64]demandrepair.CIRepository)
	repoIDs := make([]int64, 0, len(source.Repositories()))
	for _, repo := range source.Repositories() {
		repos[repo.GitHubID] = repo
		repoIDs = append(repoIDs, repo.GitHubID)
	}
	if len(scopes) == 0 {
		var err error
		scopes, err = ledger.GuardedDirHistoricalScopes(ctx, source.SourceID(), repoIDs, at.Add(-cihealth.MaxJobSizingReviewWindow), at, maxDirSizingScopes)
		if err != nil {
			return nil, err
		}
	}
	accounting, profiles, err := ledger.ReadScalingAccounting(ctx)
	if err != nil {
		return nil, err
	}
	catalog := cihealth.JobSizingCatalog{}
	for _, profile := range profiles {
		if profile.Retired || profile.CPUMillis <= 0 || profile.RAMMiB <= 0 || profile.DiskMiB < 0 {
			continue
		}
		catalog.Tiers = append(catalog.Tiers, cihealth.JobSizingTier{
			Name:      profile.Name,
			CPUMilli:  uint64(profile.CPUMillis),
			RAMBytes:  uint64(profile.RAMMiB) * 1048576,
			DiskBytes: uint64(profile.DiskMiB) * 1048576,
		})
	}
	window := cihealth.JobSizingReviewWindow{
		From: at.Add(-cihealth.MaxJobSizingReviewWindow), AsOf: at, LatestCompletionMaxAge: dirSizingCompletionFresh,
	}
	groups := make(map[dirSizingCohortKey][]admission.DirJobHistoryRow)
	coverage := make(map[dirSizingCohortKey]cihealth.TrendCoverage)
	latestHost := make(map[dirSizingCohortKey]string)
	latestSeen := make(map[dirSizingCohortKey]time.Time)

	for _, scope := range scopes {
		repo, ok := repos[scope.RepositoryID]
		if !ok || scope.Source != source.SourceID() || scope.WorkflowID <= 0 {
			continue
		}
		rows, limited, err := ledger.GuardedDirJobHistory(ctx, scope, repo, at)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if row.Profile == "" || row.Revision <= 0 || row.Resources.CPU <= 0 || row.Resources.RAM <= 0 ||
				row.StartedAt.Before(window.From) || !row.CompletedAt.IsZero() && row.CompletedAt.After(at) {
				continue
			}
			key := dirSizingCohortKey{
				scope:   scope,
				profile: row.Profile, revision: row.Revision,
			}
			groups[key] = append(groups[key], row)
			if limited || row.Job.Attempt.Attempt == 1 && !row.CompletedAt.IsZero() && row.Usage == nil {
				coverage[key] = cihealth.TrendCoveragePartial
			}
			if row.ObservedAt.After(latestSeen[key]) {
				latestSeen[key], latestHost[key] = row.ObservedAt, row.Host
			}
		}
	}

	keys := recentDirSizingCohorts(latestSeen)
	out := make([]cihealth.JobSizingAdvisory, 0, len(keys))
	for _, key := range keys {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		rows := groups[key]
		shape := cihealth.JobSizingShape{CPUMilli: uint64(rows[0].Resources.CPU), RAMBytes: uint64(rows[0].Resources.RAM) * 1048576}
		cov := coverage[key]
		if cov == 0 {
			cov = cihealth.TrendCoverageComplete
		}
		// A retained execution can outlive its mapping. A new revision with
		// the same name must never inherit the old revision's suggestions.
		current := false
		for _, mapping := range accounting.PoolProfiles {
			if mapping.Sequence == key.revision && mapping.SizeProfile == key.profile &&
				mapping.Resources == rows[0].Resources && mapping.Repository == repos[key.scope.RepositoryID].GarmID {
				current = true
				break
			}
		}
		if !current || !slices.ContainsFunc(catalog.Tiers, func(t cihealth.JobSizingTier) bool {
			return t.Name == key.profile && t.CPUMilli == shape.CPUMilli && t.RAMBytes == shape.RAMBytes &&
				t.DiskBytes == uint64(rows[0].Resources.Disk)*1048576
		}) {
			cov = cihealth.TrendCoveragePartial
		}
		candidates := make([]cihealth.SizingCandidate, 0, len(rows))
		for _, row := range rows {
			if row.Resources != rows[0].Resources {
				return nil, cihealth.ErrJobSizingFacts
			}
			if row.Usage == nil {
				continue
			}
			outcome := cihealth.TrendOutcomeOtherTerminal
			switch row.Conclusion {
			case "success":
				outcome = cihealth.TrendOutcomeSuccess
			case "failure":
				outcome = cihealth.TrendOutcomeFailure
			case "":
				outcome = cihealth.TrendOutcomeUnknown
			}
			var completion cihealth.JobSizingCompletion
			if !row.CompletedAt.IsZero() {
				completion = cihealth.JobSizingCompletion{
					Job: row.Job, StartedAt: row.StartedAt, EndedAt: row.CompletedAt, ObservedAt: row.ObservedAt,
				}
			}
			candidates = append(candidates, cihealth.SizingCandidate{
				Identity: cihealth.SizingCohortIdentity{Profile: key.profile, Revision: strconv.FormatInt(key.revision, 10)},
				Sample: cihealth.JobSizingSample{
					Resources:  row.Usage.JobResourceSummary(),
					Completion: completion,
					Shape:      shape,
					Outcome:    outcome,
					// Only the local runner is measured. A positive risk
					// excludes a sample even if other readings are missing.
					RiskKnown: row.Usage.RiskKnown || row.Usage.Risks != 0,
					Risks:     row.Usage.Risks,
				},
			})
		}
		cohortCatalog := catalog
		cohortCatalog.CurrentTier = key.profile
		hostCtx := dirSizingHostContext(accounting, latestHost[key])
		proj, err := cihealth.ProjectJobSizingCohort(key.scope, cihealth.SizingCohortIdentity{
			Profile: key.profile, Revision: strconv.FormatInt(key.revision, 10),
		}, shape, cov, true, window, candidates)
		if err != nil {
			return nil, err
		}
		advisory, err := cihealth.ReviewJobSizingAdvisoryWithCatalog(proj, window, hostCtx, cohortCatalog)
		if err != nil {
			return nil, err
		}
		out = append(out, advisory)
	}
	return out, nil
}

func dirSizingHostContext(accounting admission.BrokerGrantState, hostID string) cihealth.JobSizingHostContext {
	if hostID == "" {
		return cihealth.JobSizingHostContext{}
	}
	host, ok := accounting.Config.Hosts[hostID]
	if !ok || host.Budget.CPU <= 0 || host.Budget.RAM <= 0 {
		return cihealth.JobSizingHostContext{}
	}
	used := accounting.Allocated.Hosts[hostID]
	if used.CPU < 0 || used.RAM < 0 || used.CPU > host.Budget.CPU || used.RAM > host.Budget.RAM {
		return cihealth.JobSizingHostContext{}
	}
	return cihealth.JobSizingHostContext{
		Known: true, Host: hostID,
		CPUBudgetMilli: uint64(host.Budget.CPU), CPUAllocatedMilli: uint64(used.CPU),
		RAMBudgetBytes: uint64(host.Budget.RAM) * 1048576, RAMAllocatedBytes: uint64(used.RAM) * 1048576,
	}
}

// A bounded snapshot must not permanently hide recently used workflows or
// revisions behind lower-numbered historical identities.
func recentDirSizingCohorts(latestSeen map[dirSizingCohortKey]time.Time) []dirSizingCohortKey {
	keys := make([]dirSizingCohortKey, 0, len(latestSeen))
	for key := range latestSeen {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b dirSizingCohortKey) int {
		if c := latestSeen[b].Compare(latestSeen[a]); c != 0 {
			return c
		}
		if c := cmp.Compare(a.scope.Source, b.scope.Source); c != 0 {
			return c
		}
		if c := cmp.Compare(a.scope.RepositoryID, b.scope.RepositoryID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.scope.WorkflowID, b.scope.WorkflowID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.profile, b.profile); c != 0 {
			return c
		}
		return cmp.Compare(a.revision, b.revision)
	})

	return keys[:min(len(keys), maxDirSizingCohorts)]
}

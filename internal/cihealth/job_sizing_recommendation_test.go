package cihealth

import (
	"fmt"
	"testing"
	"time"
)

func recommendationFixture(t *testing.T, count int, span time.Duration, cpuPeak, ramPeak uint64) (SizingCohortProjection, JobSizingReviewWindow) {
	t.Helper()
	return recommendationFixtureForShape(t, count, span, cpuPeak, ramPeak, JobSizingShape{CPUMilli: 2000, RAMBytes: 4 << 30}, SizingCohortIdentity{Profile: "medium", Revision: "3"})
}

func recommendationFixtureForShape(t *testing.T, count int, span time.Duration, cpuPeak, ramPeak uint64, shape JobSizingShape, identity SizingCohortIdentity) (SizingCohortProjection, JobSizingReviewWindow) {
	t.Helper()
	at := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	window := JobSizingReviewWindow{From: at.Add(-30 * 24 * time.Hour), AsOf: at, LatestCompletionMaxAge: 7 * 24 * time.Hour}
	scope := TrendScope{Source: "fixture", RepositoryID: 42, WorkflowID: 7}
	candidates := make([]SizingCandidate, 0, count)
	base := at.Add(-span - 48*time.Hour)
	for i := range count {
		start := base.Add(time.Duration(i) * ((span + 24*time.Hour) / time.Duration(max(count-1, 1))))
		end := start.Add(10 * time.Minute)
		samples := make([]JobResourceSample, 61)
		for j := range samples {
			at := start.Add(time.Duration(j) * 10 * time.Second)
			cpu := uint64(at.Sub(start)) * cpuPeak / 1000
			samples[j] = JobResourceSample{
				Job:               JobKey{Attempt: AttemptKey{Source: scope.Source, RepositoryID: scope.RepositoryID, WorkflowID: scope.WorkflowID, RunID: int64(100 + i), Attempt: 1}, JobID: int64(1000 + i)},
				RunnerIncarnation: fmt.Sprintf("%064x", i+1),
				At:                at, CPUTimeNanos: ResourceValue{Known: true, Value: cpu},
				RAMBytes: ResourceValue{Known: true, Value: ramPeak}, DiskUsedBytes: ResourceValue{Known: true, Value: 1 << 30},
			}
		}
		summary, err := SummarizeJobResources(JobResourceScope{
			Job: samples[0].Job, RunnerIncarnation: samples[0].RunnerIncarnation,
			StartedAt: start, EndAt: end, AsOf: end.Add(time.Second), MaxGap: 30 * time.Second,
		}, samples)
		if err != nil {
			t.Fatalf("summarize: %v", err)
		}
		candidates = append(candidates, SizingCandidate{
			Identity: identity,
			Sample: JobSizingSample{
				Resources: summary, Shape: shape, Outcome: TrendOutcomeSuccess, RiskKnown: true,
				Completion: JobSizingCompletion{Job: samples[0].Job, StartedAt: start, EndedAt: end, ObservedAt: end.Add(time.Second)},
			},
		})
	}
	proj, err := ProjectJobSizingCohort(scope, identity, shape, TrendCoverageComplete, true, window, candidates)
	if err != nil {
		t.Fatalf("project: %v", err)
	}
	return proj, window
}

func TestReviewJobSizingAdvisoryWithCatalogConfidenceTiersAndRightSizing(t *testing.T) {
	catalog := JobSizingCatalog{CurrentTier: "medium", Tiers: []JobSizingTier{
		{Name: "small", CPUMilli: 1000, RAMBytes: 2 << 30, DiskBytes: 10 << 30},
		{Name: "medium", CPUMilli: 2000, RAMBytes: 4 << 30, DiskBytes: 20 << 30},
		{Name: "heavy", CPUMilli: 4000, RAMBytes: 8 << 30, DiskBytes: 40 << 30},
	}}

	t.Run("high confidence low usage flags manual review without downsize target", func(t *testing.T) {
		proj, window := recommendationFixture(t, 40, 14*24*time.Hour, 500, 1<<30)
		got, err := ReviewJobSizingAdvisoryWithCatalog(proj, window, JobSizingHostContext{}, catalog)
		if err != nil {
			t.Fatal(err)
		}
		if got.Confidence != JobSizingConfidenceHigh || got.Outcome != JobSizingAdvisoryUnchanged ||
			got.CPU.Suggested != nil || got.RAM.Suggested != nil ||
			got.RightSizingReview.State != JobSizingRightSizingReviewCandidate ||
			got.RunnerSize.State != JobSizingTierCurrentSufficient || got.RunnerSize.Recommended != "medium" ||
			got.Percentiles.CPUP95Milli == nil || *got.Percentiles.CPUP95Milli > 1000 {
			t.Fatalf("unexpected high-confidence review: %+v", got)
		}
	})

	t.Run("minimum gate advises upward tier", func(t *testing.T) {
		proj, window := recommendationFixture(t, 20, 7*24*time.Hour, 1800, 3<<30)
		got, err := ReviewJobSizingAdvisoryWithCatalog(proj, window, JobSizingHostContext{}, catalog)
		if err != nil {
			t.Fatal(err)
		}
		if got.Confidence != JobSizingConfidenceLow || got.Outcome != JobSizingAdvisoryIncreaseAdvised ||
			got.RunnerSize.State != JobSizingTierAdvised || got.RunnerSize.Recommended != "heavy" {
			t.Fatalf("2250m target must map to heavy at minimum confidence gate: %+v", got)
		}
	})

	t.Run("upward target maps to smallest fitting tier", func(t *testing.T) {
		proj, window := recommendationFixture(t, 30, 10*24*time.Hour, 1900, 3800<<20)
		diskCatalog := catalog
		diskCatalog.Tiers = append([]JobSizingTier(nil), catalog.Tiers...)
		diskCatalog.Tiers[1].DiskBytes = 1 << 30
		got, err := ReviewJobSizingAdvisoryWithCatalog(proj, window, JobSizingHostContext{}, diskCatalog)
		if err != nil {
			t.Fatal(err)
		}
		if got.Confidence != JobSizingConfidenceModerate || got.RunnerSize.State != JobSizingTierAdvised ||
			got.RunnerSize.Recommended != "heavy" || got.Disk.Suggested == nil || *got.Disk.Suggested != (1<<30)+((1<<30)+3)/4 {
			t.Fatalf("unexpected tier advice: %+v", got)
		}
	})

	t.Run("no configured tier fits", func(t *testing.T) {
		shape := JobSizingShape{CPUMilli: 4000, RAMBytes: 8 << 30}
		identity := SizingCohortIdentity{Profile: "heavy", Revision: "1"}
		proj, window := recommendationFixtureForShape(t, 20, 7*24*time.Hour, 3900, 7900<<20, shape, identity)
		got, err := ReviewJobSizingAdvisoryWithCatalog(proj, window, JobSizingHostContext{}, catalog)
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != JobSizingAdvisoryIncreaseAdvised || got.RunnerSize.State != JobSizingTierNoMatchingTier {
			t.Fatalf("expected no_matching_tier when advised target exceeds every configured tier: %+v", got)
		}
	})

	t.Run("risk evidence blocks right-sizing review", func(t *testing.T) {
		proj, window := recommendationFixture(t, 40, 14*24*time.Hour, 500, 1<<30)
		proj.Cohort.Samples[0].Risks = JobSizingOOM
		got, err := ReviewJobSizingAdvisoryWithCatalog(proj, window, JobSizingHostContext{}, catalog)
		if err != nil {
			t.Fatal(err)
		}
		if got.Confidence != JobSizingConfidenceInsufficient || got.RightSizingReview.State != JobSizingRightSizingNotCandidate ||
			got.RightSizingReview.Reason != JobSizingRightSizingReasonConfidence {
			t.Fatalf("risk must withhold confidence and right-sizing: %+v", got)
		}
	})
}

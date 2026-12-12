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

func TestCatalogSizingRequiresObservedHistoryAndDiskEvidence(t *testing.T) {
	catalog := JobSizingCatalog{CurrentTier: "medium", Tiers: []JobSizingTier{
		{Name: "medium", CPUMilli: 2000, RAMBytes: 4 << 30, DiskBytes: 1 << 30},
		{Name: "large", CPUMilli: 4000, RAMBytes: 8 << 30, DiskBytes: 4 << 30},
	}}
	review := func(proj SizingCohortProjection, w JobSizingReviewWindow) JobSizingAdvisory {
		t.Helper()
		a, err := ReviewJobSizingAdvisoryWithCatalog(proj, w, JobSizingHostContext{}, catalog)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	t.Run("short observed span inside long selected window", func(t *testing.T) {
		proj, w := recommendationFixture(t, 40, 7*24*time.Hour, 500, 1<<30)
		got := review(proj, w)
		if got.Confidence != JobSizingConfidenceLow || got.RightSizingReview.State != JobSizingRightSizingNotCandidate {
			t.Fatalf("inflated confidence: %+v", got)
		}
	})
	t.Run("sparse observed peaks without disk or runner target", func(t *testing.T) {
		proj, w := recommendationFixture(t, 3, 7*24*time.Hour, 500, 1<<30)
		got := review(proj, w)
		if got.Observed.CPUPeakMilli != 500 || got.Observed.RAMPeakBytes != 1<<30 || got.Disk.Suggested != nil || got.RunnerSize.State != JobSizingTierUnavailable {
			t.Fatalf("unexpected sparse advice: %+v", got)
		}
	})
	t.Run("disk growth vetoes smaller size review", func(t *testing.T) {
		proj, w := recommendationFixture(t, 40, 15*24*time.Hour, 500, 1<<30)
		got := review(proj, w)
		if got.RunnerSize.Recommended != "large" || got.Disk.Suggested == nil || got.RightSizingReview.State != JobSizingRightSizingNotCandidate {
			t.Fatalf("conflicting advice: %+v", got)
		}
		proj.Cohort.Samples[0].Resources.DiskUsed = nil
		got = review(proj, w)
		if got.Disk.Suggested != nil || got.Disk.Samples != 39 || got.RightSizingReview.State != JobSizingRightSizingNotCandidate {
			t.Fatalf("incomplete disk evidence: %+v", got)
		}
	})
}

func TestSizingSeparatesDistinctJobsWithinAnAttempt(t *testing.T) {
	base, w := recommendationFixture(t, 22, 8*24*time.Hour, 1800, 3<<30)
	input := sizingCandidatesFor(base.Identity, base.Cohort)
	second := input[0]
	second.Sample.Resources.Scope.Job.JobID = 123456
	second.Sample.Completion.Job = second.Sample.Resources.Scope.Job
	second.Sample.Resources.Scope.RunnerIncarnation = fmt.Sprintf("%064x", 123456)
	second.Sample.Resources.CPU = nil
	project := func(extra SizingCandidate) SizingCohortProjection {
		t.Helper()
		got, err := ProjectJobSizingCohort(base.Scope, base.Identity, base.Cohort.Shape, TrendCoverageComplete, true, w, append(input, extra))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	ambiguous := project(second)
	if ambiguous.Coverage != TrendCoveragePartial || len(ambiguous.Cohort.Samples) != 21 || len(ambiguous.Rejected) != 2 ||
		ambiguous.Rejected[0].Reason != SizingRejectionAmbiguousWorkload || ambiguous.Rejected[1].Reason != SizingRejectionAmbiguousWorkload {
		t.Fatalf("distinct jobs collapsed: %+v", ambiguous.Rejected)
	}
	got, err := ReviewJobSizingAdvisoryWithCatalog(ambiguous, w, JobSizingHostContext{}, JobSizingCatalog{})
	if err != nil || got.Outcome != JobSizingAdvisoryCohortIncomplete || got.CPU.Suggested != nil || got.Disk.Suggested != nil || got.RunnerSize.State != JobSizingTierUnavailable {
		t.Fatalf("ambiguous evidence produced a recommendation: %+v %v", got, err)
	}
	second.Identity.Matrix = "separate-job"
	separate := project(second)
	if separate.Coverage != TrendCoverageComplete || len(separate.Cohort.Samples) != 22 || separate.Incomparable != 1 {
		t.Fatalf("verified matrix changed the original group: %+v", separate.Rejected)
	}
}

func TestSizingConfidenceUsesMeasuredCoverage(t *testing.T) {
	for _, tc := range []struct {
		missing    int
		confidence string
	}{{1, JobSizingConfidenceModerate}, {6, JobSizingConfidenceLow}} {
		proj, w := recommendationFixture(t, 40, 15*24*time.Hour, 500, 1<<30)
		r := &proj.Cohort.Samples[0].Resources
		remaining := r.Samples - 1 - tc.missing
		r.CPU.Coverage = ResourceCoverage{Intervals: remaining, Duration: time.Duration(remaining) * 10 * time.Second}
		a, err := ReviewJobSizingAdvisoryWithCatalog(proj, w, JobSizingHostContext{}, JobSizingCatalog{})
		if err != nil || a.Confidence != tc.confidence || a.RightSizingReview.State != JobSizingRightSizingNotCandidate {
			t.Fatalf("%d missing intervals: %+v %v", tc.missing, a, err)
		}
	}
}

func TestSizingHeadroomUsesFullFittingTier(t *testing.T) {
	proj, w := recommendationFixture(t, 20, 7*24*time.Hour, 1800, 3<<30)
	catalog := JobSizingCatalog{CurrentTier: "medium", Tiers: []JobSizingTier{
		{Name: "medium", CPUMilli: 2000, RAMBytes: 4 << 30, DiskBytes: 8 << 30},
		{Name: "no-disk-reservation", CPUMilli: 3000, RAMBytes: 4 << 30},
		{Name: "large", CPUMilli: 4000, RAMBytes: 8 << 30, DiskBytes: 16 << 30},
	}}
	host := JobSizingHostContext{Known: true, Host: "test", CPUBudgetMilli: 3000, RAMBudgetBytes: 6 << 30}
	a, err := ReviewJobSizingAdvisoryWithCatalog(proj, w, host, catalog)
	if err != nil || a.RunnerSize.Recommended != "large" || a.Host.Fit != JobSizingHostFitDoesNotFit {
		t.Fatalf("rounded tier fit: %+v %v", a, err)
	}
	proj.Cohort.Samples[0].Resources.RAM = nil
	proj.Cohort.Samples[0].Resources.RAMMean = nil
	a, err = ReviewJobSizingAdvisoryWithCatalog(proj, w, host, catalog)
	if err != nil || a.RunnerSize.State != JobSizingTierUnavailable || a.CPU.Suggested == nil {
		t.Fatalf("missing memory measurement must withhold tier, preserve CPU: %+v %v", a, err)
	}
}

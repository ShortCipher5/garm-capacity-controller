package cihealth

import (
	"cmp"
	"math"
	"slices"
	"time"
)

const (
	JobSizingConfidenceInsufficient = "insufficient"
	JobSizingConfidenceLow          = "low"
	JobSizingConfidenceModerate     = "moderate"
	JobSizingConfidenceHigh         = "high"
)

const (
	JobSizingConfidenceReasonBlocked      = "cohort_review_incomplete"
	JobSizingConfidenceReasonMinimumGate  = "minimum_samples_span_and_coverage"
	JobSizingConfidenceReasonModerateGate = "thirty_samples_ten_days_95pct_coverage"
	JobSizingConfidenceReasonHighGate     = "forty_samples_fourteen_days_full_coverage"
)

const (
	JobSizingTierUnavailable       = "unavailable"
	JobSizingTierCurrentSufficient = "current_sufficient"
	JobSizingTierAdvised           = "tier_advised"
	JobSizingTierNoMatchingTier    = "no_matching_tier"

	JobSizingTierReasonBlocked        = "cohort_review_incomplete"
	JobSizingTierReasonNoFit          = "no_configured_tier_fits_target"
	JobSizingTierReasonCurrentMatches = "installed_tier_meets_observed_target"
	JobSizingTierReasonLargerFits     = "smallest_configured_tier_meets_observed_target"
)

const (
	JobSizingRightSizingNotCandidate    = "not_candidate"
	JobSizingRightSizingReviewCandidate = "review_candidate"

	JobSizingRightSizingReasonConfidence   = "requires_high_confidence_cohort"
	JobSizingRightSizingReasonRisk         = "risk_or_unsuccessful_outcomes_present"
	JobSizingRightSizingReasonIncrease     = "increase_advised_or_blocked"
	JobSizingRightSizingReasonUsage        = "p95_usage_not_below_half_of_installed"
	JobSizingRightSizingReasonCleanWindows = "sustained_low_p95_requires_manual_multi_window_review"
)

// JobSizingPercentiles reports nearest-rank p50 and p95 across qualifying
// primary samples only. Retried, unsuccessful, at-risk, or low-coverage runs
// never contribute. Nil means no qualifying measurement, never zero usage.
type JobSizingPercentiles struct {
	CPUP50Milli  *uint64
	CPUP95Milli  *uint64
	RAMP50Bytes  *uint64
	RAMP95Bytes  *uint64
	DiskP95Bytes *uint64
}

// JobSizingTier is one configured runner-size catalog entry. A zero disk
// reservation does not prove capacity for a positive volume target.
type JobSizingTier struct {
	Name      string
	CPUMilli  uint64
	RAMBytes  uint64
	DiskBytes uint64
}

// JobSizingCatalog supplies the configured runner-size tiers and the tier
// currently installed for the reviewed pool. It is display-only.
type JobSizingCatalog struct {
	CurrentTier string
	Tiers       []JobSizingTier
}

type JobSizingRunnerSizeAdvice struct {
	State       string
	Current     string
	Recommended string
	CPUMilli    *uint64
	RAMBytes    *uint64
	DiskBytes   *uint64
	Reason      string
}

// JobSizingRightSizingReview flags a sustained low-usage cohort for manual
// operator review. It never produces a smaller CPU/RAM target by itself.
type JobSizingRightSizingReview struct {
	State  string
	Reason string
}

// ReviewJobSizingAdvisoryWithCatalog derives the upward-only advisory plus
// cohort percentiles, confidence, runner-size tier mapping, disk target and
// conservative right-sizing review signal. Nothing here writes pool settings,
// resizes runners, or authorizes placement.
func ReviewJobSizingAdvisoryWithCatalog(proj SizingCohortProjection, window JobSizingReviewWindow, host JobSizingHostContext, catalog JobSizingCatalog) (JobSizingAdvisory, error) {
	out, err := ReviewJobSizingAdvisory(proj, window, host)
	if err != nil {
		return JobSizingAdvisory{}, err
	}
	if len(catalog.Tiers) > 64 {
		return JobSizingAdvisory{}, ErrJobSizingFacts
	}
	for _, tier := range catalog.Tiers {
		if !validSizingIdentity(SizingCohortIdentity{Profile: tier.Name}) || tier.CPUMilli == 0 || tier.RAMBytes == 0 {
			return JobSizingAdvisory{}, ErrJobSizingFacts
		}
	}

	cpuPeaks, ramPeaks, diskPeaks := qualifyingSizingPeaks(proj.Cohort)
	out.Percentiles = JobSizingPercentiles{
		CPUP50Milli:  nearestRankPercentile(cpuPeaks, 50),
		CPUP95Milli:  nearestRankPercentile(cpuPeaks, 95),
		RAMP50Bytes:  nearestRankPercentile(ramPeaks, 50),
		RAMP95Bytes:  nearestRankPercentile(ramPeaks, 95),
		DiskP95Bytes: nearestRankPercentile(diskPeaks, 95),
	}
	out.Confidence, out.ConfidenceReason = jobSizingConfidence(out, proj.Cohort)

	installedDisk := uint64(0)
	current, hasCurrent := findSizingTier(catalog.Tiers, catalog.CurrentTier)
	if hasCurrent {
		installedDisk = current.DiskBytes
	}
	if out.Confidence != JobSizingConfidenceInsufficient && out.Disk.State == JobSizingDiskObserved &&
		out.Disk.Qualified >= MinJobSizingPrimaryAttempts && out.Disk.Samples == out.Disk.Qualified {
		if margin := quarterCeil(out.Disk.Peak); margin <= math.MaxUint64-out.Disk.Peak {
			target := out.Disk.Peak + margin
			if target > installedDisk {
				out.Disk.Suggested = &target
			}
		}
	}
	out.RunnerSize = jobSizingRunnerSizeAdvice(out, catalog, current, hasCurrent)
	if tier := out.RunnerSize; host.Known && tier.State == JobSizingTierAdvised {
		// The selected tier may round either dimension above the measured
		// floor. Report headroom for one whole additional runner at that tier.
		out.Host = jobSizingHostView(host, out.Installed, tier.CPUMilli, tier.RAMBytes)
		if (*tier.CPUMilli > out.Host.CPUHeadroomMilli/2 || *tier.RAMBytes > out.Host.RAMHeadroomBytes/2) &&
			!slices.Contains(out.Warnings, JobSizingWarningInsufficientSpareCapacity) {
			out.Warnings = append(out.Warnings, JobSizingWarningInsufficientSpareCapacity)
		}
	}
	out.RightSizingReview = jobSizingRightSizingReview(out)
	return out, nil
}

func qualifyingSizingPeaks(c JobSizingCohort) (cpu, ram, disk []uint64) {
	if c.Comparability != JobSizingReviewedComparable {
		return
	}
	for _, sample := range c.Samples {
		r := sample.Resources
		completion, ok := sizingCompletionEnd(r.Scope, sample.Completion)
		if !ok || !sizingCleanSample(sample, completion) {
			continue
		}
		if r.CPU != nil && sizingCoverageSufficient(r.CPU.Coverage.Duration, r.Window) {
			cpu = append(cpu, r.CPU.PeakIntervalMilliCPU)
		}
		if r.RAM != nil && r.RAMMean != nil && sizingCoverageSufficient(r.RAMMean.Coverage.Duration, r.Window) {
			ram = append(ram, r.RAM.SampleMax)
		}
		if r.DiskUsed != nil {
			if _, valid := jobSizingGaugeSpan(r, r.DiskUsed, r.Scope.StartedAt.UTC(), r.Scope.EndAt.UTC()); valid {
				disk = append(disk, r.DiskUsed.SampleMax)
			}
		}
	}
	return cpu, ram, disk
}

func nearestRankPercentile(values []uint64, percentile int) *uint64 {
	if len(values) == 0 || percentile <= 0 || percentile > 100 {
		return nil
	}
	sorted := append([]uint64(nil), values...)
	slices.Sort(sorted)
	rank := (percentile*len(sorted) + 99) / 100
	v := sorted[rank-1]
	return &v
}

func jobSizingConfidence(a JobSizingAdvisory, cohort JobSizingCohort) (string, string) {
	switch a.Outcome {
	case JobSizingAdvisoryIncreaseAdvised, JobSizingAdvisoryUnchanged:
	default:
		return JobSizingConfidenceInsufficient, JobSizingConfidenceReasonBlocked
	}
	// Count elapsed coverage, not just the number of samples clearing
	// the minimum 90% gate. A 30-day search window proves no history span.
	var first, last time.Time
	full, moderate := true, true
	for _, sample := range cohort.Samples {
		r := sample.Resources
		completion := sample.Completion.EndedAt
		if !sizingCleanSample(sample, completion) {
			continue
		}
		if first.IsZero() || completion.Before(first) {
			first = completion
		}
		if completion.After(last) {
			last = completion
		}
		if r.CPU == nil || r.RAMMean == nil {
			full, moderate = false, false
			continue
		}
		covered := min(r.CPU.Coverage.Duration, r.RAMMean.Coverage.Duration)
		full = full && covered == r.Window
		moderate = moderate && covered*20 >= r.Window*19
	}
	if a.Samples.Successful >= 40 && full && last.Sub(first) >= 14*24*time.Hour {
		return JobSizingConfidenceHigh, JobSizingConfidenceReasonHighGate
	}
	if a.Samples.Successful >= 30 && moderate && last.Sub(first) >= 10*24*time.Hour {
		return JobSizingConfidenceModerate, JobSizingConfidenceReasonModerateGate
	}
	return JobSizingConfidenceLow, JobSizingConfidenceReasonMinimumGate
}

func findSizingTier(tiers []JobSizingTier, name string) (JobSizingTier, bool) {
	for _, tier := range tiers {
		if tier.Name == name {
			return tier, true
		}
	}
	return JobSizingTier{}, false
}

func jobSizingRunnerSizeAdvice(a JobSizingAdvisory, catalog JobSizingCatalog, current JobSizingTier, hasCurrent bool) JobSizingRunnerSizeAdvice {
	out := JobSizingRunnerSizeAdvice{State: JobSizingTierUnavailable, Current: catalog.CurrentTier, Reason: JobSizingTierReasonBlocked}
	qualified := func(state string) bool {
		return state == JobSizingAdvisoryIncreaseAdvised || state == JobSizingAdvisoryUnchanged
	}
	if !qualified(a.CPU.State) || !qualified(a.RAM.State) {
		return out
	}
	targetCPU, targetRAM := a.Installed.CPUMilli, a.Installed.RAMBytes
	if a.CPU.Suggested != nil {
		targetCPU = *a.CPU.Suggested
	}
	if a.RAM.Suggested != nil {
		targetRAM = *a.RAM.Suggested
	}
	var targetDisk uint64
	if hasCurrent {
		targetDisk = current.DiskBytes
	}
	if a.Disk.Suggested != nil {
		targetDisk = *a.Disk.Suggested
	}
	fits := func(t JobSizingTier) bool {
		return t.CPUMilli >= targetCPU && t.RAMBytes >= targetRAM && t.DiskBytes >= targetDisk
	}
	if hasCurrent && fits(current) {
		out.State, out.Reason = JobSizingTierCurrentSufficient, JobSizingTierReasonCurrentMatches
		out.Recommended = current.Name
		return out
	}
	candidates := make([]JobSizingTier, 0, len(catalog.Tiers))
	for _, tier := range catalog.Tiers {
		if fits(tier) {
			candidates = append(candidates, tier)
		}
	}
	if len(candidates) == 0 {
		out.State, out.Reason = JobSizingTierNoMatchingTier, JobSizingTierReasonNoFit
		return out
	}
	slices.SortFunc(candidates, func(x, y JobSizingTier) int {
		if c := cmp.Compare(x.CPUMilli, y.CPUMilli); c != 0 {
			return c
		}
		if c := cmp.Compare(x.RAMBytes, y.RAMBytes); c != 0 {
			return c
		}
		if c := cmp.Compare(x.DiskBytes, y.DiskBytes); c != 0 {
			return c
		}
		return cmp.Compare(x.Name, y.Name)
	})
	chosen := candidates[0]
	out.State, out.Reason = JobSizingTierAdvised, JobSizingTierReasonLargerFits
	out.Recommended = chosen.Name
	out.CPUMilli, out.RAMBytes = &chosen.CPUMilli, &chosen.RAMBytes
	if chosen.DiskBytes > 0 {
		out.DiskBytes = &chosen.DiskBytes
	}
	return out
}

func jobSizingRightSizingReview(a JobSizingAdvisory) JobSizingRightSizingReview {
	if a.Confidence != JobSizingConfidenceHigh {
		return JobSizingRightSizingReview{State: JobSizingRightSizingNotCandidate, Reason: JobSizingRightSizingReasonConfidence}
	}
	if a.Samples.AtRisk != 0 || a.Samples.Unsuccessful != 0 || a.Samples.Unknown != 0 {
		return JobSizingRightSizingReview{State: JobSizingRightSizingNotCandidate, Reason: JobSizingRightSizingReasonRisk}
	}
	if a.Outcome != JobSizingAdvisoryUnchanged || a.CPU.Suggested != nil || a.RAM.Suggested != nil ||
		a.Disk.Suggested != nil || a.Disk.Samples != a.Samples.Successful || a.RunnerSize.State != JobSizingTierCurrentSufficient {
		return JobSizingRightSizingReview{State: JobSizingRightSizingNotCandidate, Reason: JobSizingRightSizingReasonIncrease}
	}
	if a.Percentiles.CPUP95Milli == nil || a.Percentiles.RAMP95Bytes == nil ||
		*a.Percentiles.CPUP95Milli >= (a.Installed.CPUMilli+1)/2 || *a.Percentiles.RAMP95Bytes >= (a.Installed.RAMBytes+1)/2 {
		return JobSizingRightSizingReview{State: JobSizingRightSizingNotCandidate, Reason: JobSizingRightSizingReasonUsage}
	}
	return JobSizingRightSizingReview{State: JobSizingRightSizingReviewCandidate, Reason: JobSizingRightSizingReasonCleanWindows}
}

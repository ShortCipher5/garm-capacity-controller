package cihealth

import (
	"encoding/json"
	"strconv"
	"time"
)

// VerifiedUsageState classifies one exact attempt/job's resource usage
// evidence. Unavailable and Stale records never carry measured numbers;
// Partial records carry only what was actually measured with its coverage;
// Verified records fully cover the requested window for the measured metrics.
type VerifiedUsageState string

const (
	VerifiedUsageUnavailable VerifiedUsageState = "unavailable"
	VerifiedUsageStale       VerifiedUsageState = "stale"
	VerifiedUsagePartial     VerifiedUsageState = "partial"
	VerifiedUsageVerified    VerifiedUsageState = "verified"
)

// UsageOmissionReason is the machine-readable reason measured usage is absent
// or incomplete. It is an omission reason, never a zero measurement.
type UsageOmissionReason string

const (
	UsageOmissionNone                  UsageOmissionReason = ""
	UsageOmissionJoinUnsupported       UsageOmissionReason = "provider_origin_join_unsupported"
	UsageOmissionEvidenceMismatch      UsageOmissionReason = "attribution_evidence_mismatch"
	UsageOmissionStaleEvidence         UsageOmissionReason = "stale_evidence"
	UsageOmissionUnbracketed           UsageOmissionReason = "unbracketed_samples"
	UsageOmissionCounterDiscontinuity  UsageOmissionReason = "counter_discontinuity"
	UsageOmissionJobTooShort           UsageOmissionReason = "job_too_short_uncaptured"
	UsageOmissionOverlap               UsageOmissionReason = "overlapping_jobs"
	UsageOmissionDiskUnmeasured        UsageOmissionReason = "disk_not_independently_measured"
	UsageOmissionDiskUnsupported       UsageOmissionReason = "disk_unsupported_by_sources"
	UsageOmissionCollectionUnavailable UsageOmissionReason = "collection_unavailable"
)

// VerifiedJobUsageRecord is the exported per-attempt/job verified-usage
// contract. The persistence plan consumes these records durably; the CI
// Health UI renders their wire projection; sizing cohorts consume only
// Verified or Partial records. Measured is non-nil only for Verified and
// Partial states, and it preserves the existing reducer's coverage, sample
// counts and omission behavior exactly. Host free disk is not job usage:
// disk metrics appear only when independently bound samples supplied them.
// AsOf is the latest actual supporting source observation, or the latest
// valid claim observation for a rejected record. It is zero if no source
// time is known; it is never the render or evaluation time.
type VerifiedJobUsageRecord struct {
	Job             JobKey
	State           VerifiedUsageState
	Reason          UsageOmissionReason
	AsOf            time.Time
	Measured        *JobResourceSummary
	diskUnsupported bool // Raw disk values were omitted at the source-capability boundary.
}

// VerifiedUsageSampleSet is the bounded sampling evidence offered for one
// exact job window: the caller's requested scope, the initial binding taken
// before job start, the closing binding at the cutoff or independently
// verified stop, separate execution evidence, and the in-window samples.
type VerifiedUsageSampleSet struct {
	Placement *ExecutionPlacement `json:"placement,omitempty"`
	Scope     JobResourceScope
	Initial   *StockJobResourceBinding
	Closing   *StockJobResourceBinding
	Execution *StockJobExecutionObservation
	Samples   []JobResourceSample
}

// The reducer checks the original inputs for contradictory observations first.
// Only independently supported results can leave that boundary, even if the
// supplied counters were internally consistent and measured a complete window.
func restrictUsageMetrics(summary *JobResourceSummary, matrix AttributionCapabilityMatrix) UsageOmissionReason {
	reason := UsageOmissionNone
	if !matrix.Supports(FactCPUCounters) && summary.CPU != nil {
		summary.CPU = nil
		reason = UsageOmissionCollectionUnavailable
	}
	if !matrix.Supports(FactRAMCounters) && (summary.RAM != nil || summary.RAMMean != nil) {
		summary.RAM, summary.RAMMean = nil, nil
		reason = UsageOmissionCollectionUnavailable
	}
	if !matrix.Supports(FactDiskCounters) && (summary.DiskRead != nil || summary.DiskWrite != nil || summary.DiskUsed != nil) {
		summary.DiskRead, summary.DiskWrite, summary.DiskUsed = nil, nil, nil
		reason = UsageOmissionDiskUnsupported
	}
	return reason
}

// BuildVerifiedJobUsage validates the assembled attribution claim and the
// bounded sample set, then reduces the samples with the existing bound-job
// gate. Measured usage is returned only when the capability matrix documents
// a source that proves the provider-origin join AND the claim carries
// positively verified origin evidence under the exact enrolled repository
// scope AND both sampling brackets validate against that same verified GARM
// row. The documented stock-source matrix proves none of these, so it stays
// unavailable even when every supplied field happens to match. Independently
// proven assignment and runtime with positive coverage produce the reducer's
// exact numbers under Verified or Partial; every unsupported, mismatched,
// stale, unbracketed or discontinuous input produces an explicit Unavailable
// or Stale record with a reason and no numbers.
func BuildVerifiedJobUsage(matrix AttributionCapabilityMatrix, claim JobAttributionClaim, set VerifiedUsageSampleSet, now time.Time) VerifiedJobUsageRecord {
	record := VerifiedJobUsageRecord{Job: claim.Job, State: VerifiedUsageUnavailable, AsOf: latestClaimObservation(claim, now)}
	if now.IsZero() {
		record.Reason = UsageOmissionEvidenceMismatch
		return record
	}
	if !matrix.Supports(FactProviderOriginJoin) {
		// Capability, not field coherence, decides: the documented matrix has
		// no source that proves the provider-origin join, so no measured
		// usage may be returned no matter how well the evidence matches.
		record.Reason = UsageOmissionJoinUnsupported
		return record
	}
	attribution, err := VerifyJobAttribution(matrix, claim, now)
	if err != nil {
		record.Reason = classifyAttributionFailure(claim, now)
		return record
	}
	if verdict := classifySampleSet(attribution, set, now); verdict.reason != UsageOmissionNone {
		record.State, record.Reason = verdict.state, verdict.reason
		return record
	}
	at, fresh := usageObservationTime(claim, set, now)
	if !at.IsZero() {
		record.AsOf = at
	}
	if !fresh {
		record.State, record.Reason = VerifiedUsageStale, UsageOmissionStaleEvidence
		return record
	}
	// Preserve the same evidence time in the internal summary; downstream
	// retained measurements must not inherit an artificial newer scope time.
	set.Scope.AsOf = at
	summary, err := SummarizeBoundStockJobResources(set.Scope, set.Initial, set.Closing, set.Execution, set.Samples)
	if err != nil {
		record.Reason = UsageOmissionUnbracketed
		return record
	}
	unsupported := restrictUsageMetrics(&summary, matrix)
	record.diskUnsupported = unsupported == UsageOmissionDiskUnsupported
	if summary.Samples == 0 || (summary.CPU == nil && summary.RAM == nil && summary.RAMMean == nil &&
		summary.DiskRead == nil && summary.DiskWrite == nil && summary.DiskUsed == nil) {
		// Attribution is proven, but no counter covered the job window. A
		// short uncaptured job stays unavailable; it is not shown as zero.
		record.Reason = UsageOmissionJobTooShort
		if unsupported != UsageOmissionNone {
			record.Reason = unsupported
		}
		return record
	}
	record.Measured = &summary
	record.State = VerifiedUsagePartial
	if summary.CPU != nil && summary.CPU.Coverage.Complete && summary.RAMMean != nil && summary.RAMMean.Coverage.Complete {
		record.State = VerifiedUsageVerified
	}
	return record
}

// latestClaimObservation picks the freshest source observation time the
// rejected claim actually carries, so an unavailable record still reports
// when its evidence was seen. Observations after now are dropped; a claim
// with no valid source observation retains an unknown time.
func latestClaimObservation(claim JobAttributionClaim, now time.Time) time.Time {
	latest := time.Time{}
	for _, at := range [...]time.Time{claim.Row.ObservedAt, claim.Execution.ObservedAt, claim.Origin.AllocationObservedAt} {
		if validTime(at.UTC()) && !at.UTC().After(now.UTC()) && at.UTC().After(latest) {
			latest = at.UTC()
		}
	}
	return latest
}

// usageObservationTime requires current independent row, execution and
// closing observations for the direct verification path. The historical
// allocation proof and opening counter bracket are not observations of
// current execution. The declared window AsOf is only an upper bound;
// re-evaluation or a new AsOf cannot refresh an old supporting read.
func usageObservationTime(claim JobAttributionClaim, set VerifiedUsageSampleSet, now time.Time) (time.Time, bool) {
	var latest time.Time
	if set.Closing == nil || set.Execution == nil {
		return latest, false
	}
	fresh := true
	for _, obs := range [...]time.Time{claim.Row.ObservedAt, claim.Execution.ObservedAt, set.Closing.ObservedAt, set.Execution.ObservedAt} {
		at := obs.UTC()
		if !validTime(at) || at.After(now.UTC()) || at.After(set.Scope.AsOf.UTC()) {
			fresh = false
			continue
		}
		if at.After(latest) {
			latest = at
		}
		// Reuse the maximum reviewed sampling gap as an exclusive bound:
		// an observation exactly at the expiry no longer authorizes this view.
		if !now.UTC().Before(at.Add(MaxJobResourceGap)) {
			fresh = false
		}
	}
	return latest, fresh
}

type omission struct {
	state  VerifiedUsageState
	reason UsageOmissionReason
}

func classifyAttributionFailure(claim JobAttributionClaim, now time.Time) UsageOmissionReason {
	if claim.Origin == (VerifiedProviderOrigin{}) {
		// No documented source can supply the provider-origin join; a name,
		// mutable provider label, timing, or separate TLS on both reads
		// cannot replace the missing origin.
		return UsageOmissionJoinUnsupported
	}
	// Distinguish expired observations from contradiction: well-formed facts
	// observed outside the bounded lifetime report stale, not mismatched.
	if wellFormedStockRowEvidence(claim.Row) && claim.Execution.State != StockJobExecutionUnknown &&
		validTime(claim.Execution.StartedAt.UTC()) &&
		(!validTime(claim.Execution.ObservedAt.UTC()) || claim.Execution.ObservedAt.UTC().After(now.UTC()) ||
			claim.Row.ObservedAt.UTC().After(now.UTC()) ||
			claim.Row.ObservedAt.UTC().Before(claim.Execution.StartedAt.UTC())) {
		return UsageOmissionStaleEvidence
	}
	return UsageOmissionEvidenceMismatch
}

// classifySampleSet checks the bounded sampling evidence against the verified
// attribution before the reducer runs, so unsafe attributions are labelled
// instead of silently reduced.
func classifySampleSet(a VerifiedAttribution, set VerifiedUsageSampleSet, now time.Time) omission {
	scope := set.Scope
	if scope.Job != a.Job || !validKey(scope.Job.Attempt) || scope.Job.JobID <= 0 ||
		!validTime(scope.StartedAt.UTC()) || !validTime(scope.EndAt.UTC()) || !validTime(scope.AsOf.UTC()) ||
		!scope.EndAt.UTC().After(scope.StartedAt.UTC()) || scope.EndAt.UTC().After(scope.AsOf.UTC()) ||
		scope.AsOf.UTC().After(now.UTC()) || !scope.StartedAt.UTC().Equal(a.StartedAt) ||
		scope.EndAt.UTC().Sub(scope.StartedAt.UTC()) > MaxJobResourceWindow || scope.MaxGap <= 0 ||
		scope.MaxGap > MaxJobResourceGap || len(set.Samples) > MaxJobResourceSamples {
		return omission{VerifiedUsageUnavailable, UsageOmissionUnbracketed}
	}
	initial, closing := set.Initial, set.Closing
	if initial == nil || closing == nil || set.Execution == nil {
		return omission{VerifiedUsageUnavailable, UsageOmissionUnbracketed}
	}
	if !validStockJobResourceBinding(initial) || !validStockJobResourceBinding(closing) {
		return omission{VerifiedUsageUnavailable, UsageOmissionUnbracketed}
	}
	// Both sampling brackets must validate against the same verified GARM
	// row: a reused instance, another runner, another pool/attempt, or a
	// bracket naming a different row is never stitched on.
	for _, binding := range [...]StockJobResourceBinding{*initial, *closing} {
		if binding.Job != a.Job || binding.RunnerAgentID != a.AgentID || binding.StockSourceID != a.SourceID ||
			binding.StockPoolUUID != a.PoolID || binding.StockInstanceUUID != a.RowID ||
			binding.Runtime != a.Incarnation ||
			(scope.RunnerIncarnation != "" && binding.RunnerIncarnation != scope.RunnerIncarnation) {
			return omission{VerifiedUsageUnavailable, UsageOmissionEvidenceMismatch}
		}
	}
	if initial.RunnerIncarnation != closing.RunnerIncarnation {
		return omission{VerifiedUsageUnavailable, UsageOmissionEvidenceMismatch}
	}
	if scope.RunnerIncarnation == "" {
		scope.RunnerIncarnation = initial.RunnerIncarnation
		set.Scope = scope
	}
	if reason := ValidateCollectionWindow(set, now); reason != UsageOmissionNone {
		return omission{VerifiedUsageUnavailable, reason}
	}
	if a.ExecutionEnds && a.EndedAt.Before(scope.EndAt) {
		return omission{VerifiedUsageUnavailable, UsageOmissionUnbracketed}
	}
	if a.conflictsWithExecution(*set.Execution) {
		return omission{VerifiedUsageUnavailable, UsageOmissionEvidenceMismatch}
	}
	return omission{VerifiedUsageVerified, UsageOmissionNone}
}

// ValidateCollectionWindow enforces the bounded read-only collector rules on
// one exact job window: the initial binding must positively bracket the job
// start; the closing binding must bracket the cutoff or an independently
// verified stop; samples must stay inside the window; cumulative counters
// must never decrease (no stitching across runner reuse, reboot or counter
// resets); and a response arrival timestamp alone never proves the job was
// still executing, so separate execution evidence must cover the cutoff.
func ValidateCollectionWindow(set VerifiedUsageSampleSet, now time.Time) UsageOmissionReason {
	scope, initial, closing, execution := set.Scope, set.Initial, set.Closing, set.Execution
	if initial == nil || closing == nil || execution == nil || !validStockJobResourceBinding(initial) ||
		!validStockJobResourceBinding(closing) {
		return UsageOmissionUnbracketed
	}
	start, end := scope.StartedAt.UTC(), scope.EndAt.UTC()
	// Bind before job start, within the sampling gap.
	if initial.State != StockRunnerObservedRunning || initial.ObservedAt.UTC().After(start) ||
		start.Sub(initial.ObservedAt.UTC()) > scope.MaxGap {
		return UsageOmissionUnbracketed
	}
	// Close at the cutoff or an independently verified stop, within the gap.
	if closing.ObservedAt.UTC().Before(end) || closing.ObservedAt.UTC().Sub(end) > scope.MaxGap ||
		closing.ObservedAt.UTC().After(scope.AsOf.UTC()) {
		return UsageOmissionUnbracketed
	}
	// Never span job boundaries or stitch across replacement or reboot: the
	// exact runtime identity must be identical at both brackets.
	if initial.Runtime != closing.Runtime || initial.StockInstanceUUID != closing.StockInstanceUUID ||
		initial.StockSourceID != closing.StockSourceID || initial.StockPoolUUID != closing.StockPoolUUID ||
		initial.RunnerAgentID != closing.RunnerAgentID {
		return UsageOmissionEvidenceMismatch
	}
	// Positive historical completion does not prove counter coverage, and an
	// arrival timestamp alone does not prove the job was still executing.
	if !stockJobExecutionCovers(scope.Job, initial.RunnerAgentID, start, end, scope.AsOf.UTC(), execution) {
		return UsageOmissionUnbracketed
	}
	for i, sample := range set.Samples {
		at := sample.At.UTC()
		if sample.Job != scope.Job || sample.RunnerIncarnation != scope.RunnerIncarnation ||
			!validTime(at) || at.Before(start) || at.After(end) {
			return UsageOmissionUnbracketed
		}
		if closing.State == StockRunnerObservedStopped && !at.Before(closing.TeardownAt.UTC()) {
			return UsageOmissionUnbracketed
		}
		if i > 0 && countersDecreased(set.Samples[i-1], sample) {
			return UsageOmissionCounterDiscontinuity
		}
	}
	return UsageOmissionNone
}

func countersDecreased(previous, latest JobResourceSample) bool {
	for _, pair := range [...][2]ResourceValue{
		{previous.CPUTimeNanos, latest.CPUTimeNanos},
		{previous.DiskReadBytes, latest.DiskReadBytes},
		{previous.DiskWriteBytes, latest.DiskWriteBytes},
	} {
		if pair[0].Known && pair[1].Known && pair[1].Value < pair[0].Value {
			return true
		}
	}
	return false
}

// ReadOnlySampleProducer is the hook a qualified read-only collection source
// implements before any live collection can be enabled. The matrix must
// document its evidence class as proving the provider-origin join; no
// repository runtime currently provides an implementation.
type ReadOnlySampleProducer interface {
	EvidenceClass() AttributionEvidenceClass
}

// ExactRetainedHistory is the hook that durably retains collected samples
// against an exact, monotonically advancing revision before any live
// collection can be enabled. No repository runtime currently provides an
// implementation.
type ExactRetainedHistory interface {
	RetainedRevision() int64
}

// CollectionHooks carries the connections DecideCollection requires before
// enabling collection. Either hook nil keeps every collection unavailable.
type CollectionHooks struct {
	Producer ReadOnlySampleProducer
	History  ExactRetainedHistory
}

// CollectionDecision is the bounded read-only collector verdict for one
// candidate job window.
type CollectionDecision struct {
	Collect bool
	Reason  UsageOmissionReason
}

// CheckJobUsageWindow validates a candidate before a bounded counter read.
// It requires both identities and independently observed fresh brackets, even
// when the caller has not obtained any counter points yet.
func CheckJobUsageWindow(matrix AttributionCapabilityMatrix, claim JobAttributionClaim, set VerifiedUsageSampleSet, now time.Time) UsageOmissionReason {
	attribution, err := VerifyJobAttribution(matrix, claim, now)
	if err != nil {
		return classifyAttributionFailure(claim, now)
	}
	if !matrix.Supports(FactCPUCounters) && !matrix.Supports(FactRAMCounters) && !matrix.Supports(FactDiskCounters) {
		return UsageOmissionCollectionUnavailable
	}
	if verdict := classifySampleSet(attribution, set, now); verdict.reason != UsageOmissionNone {
		return verdict.reason
	}
	if _, fresh := usageObservationTime(claim, set, now); !fresh {
		return UsageOmissionStaleEvidence
	}
	return UsageOmissionNone
}

// DecideCollection decides whether a bounded read-only collection may run
// for one candidate window. It fails closed at every layer: the documented
// matrix must prove the provider-origin join, the claim must carry
// positively verified origin evidence under the exact enrolled repository
// scope, both sampling brackets must match the same verified GARM row, and
// a supported read-only producer plus an exact retained-history hook must
// both be connected. Without them, collection stays unavailable and the
// explicit unavailable status is preserved. A name, mutable provider label,
// timing, or separate TLS on both reads cannot authorize collection.
func DecideCollection(matrix AttributionCapabilityMatrix, claim JobAttributionClaim, set VerifiedUsageSampleSet, hooks CollectionHooks, now time.Time) CollectionDecision {
	if !matrix.Supports(FactProviderOriginJoin) {
		return CollectionDecision{false, UsageOmissionJoinUnsupported}
	}
	if hooks.Producer == nil || hooks.History == nil || hooks.History.RetainedRevision() < 0 ||
		!matrix.ClassProves(hooks.Producer.EvidenceClass(), FactProviderOriginJoin) {
		return CollectionDecision{false, UsageOmissionCollectionUnavailable}
	}
	reason := CheckJobUsageWindow(matrix, claim, set, now)
	return CollectionDecision{reason == UsageOmissionNone, reason}
}

// Wire is the read-only UI projection of one verified-usage record. Quantity
// fields are decimal strings so an eventual web adapter never narrows them
// into JavaScript Number values.
type Wire struct {
	State    VerifiedUsageState  `json:"state"`
	Reason   UsageOmissionReason `json:"reason,omitempty"`
	AsOf     *time.Time          `json:"as_of"`
	Measured *MeasuredWire       `json:"measured,omitempty"`
}

// ExecutionPlacement identifies the enrolled server and immutable broker profile
// revision used by the original runner. It is display evidence only.
type ExecutionPlacement struct {
	Server   string `json:"server"`
	Profile  string `json:"profile"`
	Revision int64  `json:"revision,string"`
	RunnerID int64  `json:"runner_id,string"`
}

func (p ExecutionPlacement) Valid() bool {
	if !stockJobLocator(p.Server) || len(p.Profile) == 0 || len(p.Profile) > 64 || p.Revision <= 0 || p.RunnerID <= 0 {
		return false
	}
	for _, c := range p.Profile {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

type MeasuredWire struct {
	Placement *ExecutionPlacement `json:"placement,omitempty"`
	Samples   int                 `json:"samples"`
	Window    string              `json:"window_ns"`
	CPU       *MetricWire         `json:"cpu,omitempty"`
	RAM       *MetricWire         `json:"ram,omitempty"`
	Disk      DiskWire            `json:"disk"`
}

type MetricWire struct {
	CoveredNanoseconds string `json:"covered_ns"`
	Complete           bool   `json:"complete"`
	AverageMilliCPU    string `json:"average_millicpu,omitempty"`
	PeakMilliCPU       string `json:"peak_interval_millicpu,omitempty"`
	MeanBytes          string `json:"mean_bytes,omitempty"`
	SamplePeakBytes    string `json:"sample_peak_bytes,omitempty"`
	GaugeSamples       int    `json:"gauge_samples,omitempty"`
}

// A sampled RAM gauge alone has no covered interval. Mean and CPU metrics
// always retain their explicit completeness flag, including false.
func (m MetricWire) MarshalJSON() ([]byte, error) {
	if m.SamplePeakBytes != "" && m.MeanBytes == "" && m.CoveredNanoseconds == "" && !m.Complete &&
		m.AverageMilliCPU == "" && m.PeakMilliCPU == "" {
		return json.Marshal(struct {
			SamplePeakBytes string `json:"sample_peak_bytes"`
			GaugeSamples    int    `json:"gauge_samples"`
		}{m.SamplePeakBytes, m.GaugeSamples})
	}
	type plain MetricWire
	return json.Marshal(plain(m))
}

// DiskWireVersion identifies the measured disk wire shape: read and write
// counters carry independent byte totals and independent coverage, and the
// used-space gauge is a separate sampled peak that never implies interval
// coverage. The previous unversioned shape projected one shared coverage pair
// taken from the read counter; decoders must never assign that historical
// read coverage to writes.
const DiskWireVersion = "disk-measured/v2"

// DiskCounterWire is one available cumulative counter total with its own
// covered nanoseconds and completeness flag. A partial total is not a
// whole-job estimate; a measured zero is preserved as "0".
type DiskCounterWire struct {
	Bytes              string `json:"bytes"`
	CoveredNanoseconds string `json:"covered_ns"`
	Complete           bool   `json:"complete"`
}

// DiskGaugeWire is the used-space gauge: a sampled peak in bytes, the count
// of gauge samples, the explicitly tracked time the peak was first reached,
// and the last sample time. It never carries interval coverage.
type DiskGaugeWire struct {
	SamplePeakBytes string    `json:"sample_peak_bytes"`
	GaugeSamples    int       `json:"gauge_samples"`
	PeakAt          time.Time `json:"peak_at"`
	LatestSampleAt  time.Time `json:"latest_sample_at"`
}

type DiskWire struct {
	State   VerifiedUsageState  `json:"state"`
	Reason  UsageOmissionReason `json:"reason,omitempty"`
	Version string              `json:"version,omitempty"`
	Read    *DiskCounterWire    `json:"read,omitempty"`
	Write   *DiskCounterWire    `json:"write,omitempty"`
	Used    *DiskGaugeWire      `json:"used,omitempty"`
}

// Wire projects the record for the CI Health UI under the documented
// capability matrix. Unavailable and Stale records project no measured
// block; Partial and Verified records project exactly the reducer's
// coverage, sample counts, time-weighted RAM average, sampled peak, and CPU
// consumption rates. Disk stays separate and reports its own unmeasured
// state instead of zero; disk counters are only shown when some documented
// source supports per-instance disk evidence and samples bound them. No
// documented source does, so the stock matrix never shows disk numbers.
func (r VerifiedJobUsageRecord) Wire(matrix AttributionCapabilityMatrix) Wire {
	out := Wire{State: r.State, Reason: r.Reason}
	if validTime(r.AsOf) {
		at := r.AsOf.UTC()
		out.AsOf = &at
	}
	if r.State != VerifiedUsageVerified && r.State != VerifiedUsagePartial {
		return out
	}
	if r.Measured == nil {
		out.State, out.Reason = VerifiedUsageUnavailable, UsageOmissionCollectionUnavailable
		return out
	}
	summary := *r.Measured
	if !matrix.Supports(FactCPUCounters) {
		summary.CPU = nil
	}
	if !matrix.Supports(FactRAMCounters) {
		summary.RAM, summary.RAMMean = nil, nil
	}
	measured := wireMeasuredCPURAM(&summary)
	measured.Disk = wireDiskSummary(&summary, r.AsOf, matrix.Supports(FactDiskCounters), r.diskUnsupported)
	if measured.CPU == nil && measured.RAM == nil && measured.Disk.State != VerifiedUsageVerified {
		out.State, out.Reason = VerifiedUsageUnavailable, UsageOmissionCollectionUnavailable
		if measured.Disk.Reason == UsageOmissionDiskUnsupported {
			out.Reason = UsageOmissionDiskUnsupported
		}
		return out
	}
	if out.State == VerifiedUsageVerified && (measured.CPU == nil || measured.RAM == nil) {
		out.State = VerifiedUsagePartial
	}
	out.Measured = measured
	return out
}

// wireDiskSummary projects independently bound disk counters and the occupied
// volume gauge with independent coverage. Unsupported capability is reported
// separately from a supported source whose samples did not cover the window;
// neither case is ever projected as a zero measurement.
func wireDiskSummary(summary *JobResourceSummary, asOf time.Time, supported, unsupported bool) DiskWire {
	hasDisk := summary.DiskRead != nil || summary.DiskWrite != nil || summary.DiskUsed != nil
	if unsupported || !supported && hasDisk {
		return DiskWire{State: VerifiedUsageUnavailable, Reason: UsageOmissionDiskUnsupported}
	}
	unmeasured := DiskWire{State: VerifiedUsageUnavailable, Reason: UsageOmissionDiskUnmeasured}
	if !hasDisk {
		return unmeasured
	}
	// Read and write are projected with independent coverage: the read
	// counter's window never stands in for the write counter's, and a
	// missing counter stays absent instead of becoming a zero. The
	// used-space gauge is a separate sampled peak, not an interval.
	disk := DiskWire{
		State:   VerifiedUsageVerified,
		Version: DiskWireVersion,
		Read:    diskCounterWire(summary.DiskRead, summary.Window, summary.Samples),
		Write:   diskCounterWire(summary.DiskWrite, summary.Window, summary.Samples),
	}
	if used := summary.DiskUsed; used != nil {
		peak, latest := used.PeakAt.UTC(), used.LatestAt.UTC()
		if used.Samples > 0 && used.Samples <= summary.Samples && validTime(peak) && validTime(latest) &&
			!peak.Before(summary.Scope.StartedAt) && !peak.After(latest) && !latest.After(summary.Scope.EndAt) &&
			!latest.After(asOf) && (used.Samples != 1 || peak.Equal(latest)) {
			disk.Used = &DiskGaugeWire{
				SamplePeakBytes: strconv.FormatUint(used.SampleMax, 10),
				GaugeSamples:    used.Samples,
				PeakAt:          peak,
				LatestSampleAt:  latest,
			}
		}
	}
	if disk.Read == nil && disk.Write == nil && disk.Used == nil {
		return unmeasured
	}
	return disk
}

func wireMeasuredCPURAM(summary *JobResourceSummary) *MeasuredWire {
	measured := &MeasuredWire{Samples: summary.Samples, Window: strconv.FormatUint(uint64(summary.Window), 10)}
	if summary.CPU != nil {
		measured.CPU = &MetricWire{
			CoveredNanoseconds: strconv.FormatUint(uint64(summary.CPU.Coverage.Duration), 10),
			Complete:           summary.CPU.Coverage.Complete,
			AverageMilliCPU:    strconv.FormatUint(summary.CPU.AverageMilliCPU, 10),
			PeakMilliCPU:       strconv.FormatUint(summary.CPU.PeakIntervalMilliCPU, 10),
		}
	}
	if summary.RAM != nil || summary.RAMMean != nil {
		ram := &MetricWire{}
		if summary.RAMMean != nil {
			ram.CoveredNanoseconds = strconv.FormatUint(uint64(summary.RAMMean.Coverage.Duration), 10)
			ram.Complete = summary.RAMMean.Coverage.Complete
			ram.MeanBytes = strconv.FormatUint(summary.RAMMean.Bytes, 10)
		}
		if summary.RAM != nil {
			ram.SamplePeakBytes = strconv.FormatUint(summary.RAM.SampleMax, 10)
			ram.GaugeSamples = summary.RAM.Samples
		}
		measured.RAM = ram
	}
	return measured
}

func diskCounterWire(counter *JobResourceCounterDelta, window time.Duration, samples int) *DiskCounterWire {
	if counter == nil || counter.Coverage.Intervals < 1 || counter.Coverage.Intervals >= samples {
		return nil
	}
	covered := counter.Coverage.Duration
	if covered <= 0 || covered > window || counter.Coverage.Complete != (covered == window) {
		return nil
	}
	return &DiskCounterWire{
		Bytes:              strconv.FormatUint(counter.Bytes, 10),
		CoveredNanoseconds: strconv.FormatUint(uint64(covered), 10),
		Complete:           counter.Coverage.Complete,
	}
}

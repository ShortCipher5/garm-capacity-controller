import {ciHealthFresh, ciHealthLease, ciHealthLeaseRemaining, readCIHealthJSON} from "./ci-health-client.js";

export const ciSizingEndpoint = "/admin/api/v1/ci-health/sizing";
const maxSize = 1 << 20;

const outcomes = ["unreviewed", "increase_advised", "unchanged", "needs_manual_review", "needs_risk_or_outcome_review", "cohort_incomplete", "coverage_unavailable", "insufficient_history", "stale_history"];
const reasons = ["not_reviewed", "incomplete_cohort_coverage", "risk_evidence_present", "unsuccessful_jobs_present", "outcome_or_risk_unknown", "insufficient_primary_attempts", "insufficient_history_span", "missing_metric_coverage", "no_fresh_primary_completion", "change_exceeds_reviewed_bound", "within_oscillation_suppression_band"];
const warnings = ["sustained_cpu_pressure", "sustained_ram_pressure", "insufficient_spare_capacity"];
const rejectionReasons = ["incomparable_identity", "profile_changed", "stale", "duplicate", "ambiguous_workload"];
const confidenceLevels = ["insufficient", "low", "moderate", "high"];
const tierStates = ["unavailable", "current_sufficient", "tier_advised", "no_matching_tier"];
const rightSizingStates = ["not_candidate", "review_candidate"];

const object = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
function exactKeys(value, required, optional = []) {
  return object(value) &&
    required.every((key) => Object.hasOwn(value, key)) &&
    Object.keys(value).every((key) => required.includes(key) || optional.includes(key));
}
function decimal(value, allowZero = false) {
  const maxInt64 = "9223372036854775807";
  return typeof value === "string" &&
    value.trim() === value &&
    ((allowZero && value === "0") || /^[1-9][0-9]{0,18}$/.test(value)) &&
    (value.length < 19 || value <= maxInt64);
}
function timestamp(value) {
  if (typeof value !== "string") return null;
  const m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/.exec(value);
  if (!m || m[1].startsWith("0000") || m[0] !== value) return null;
  const seconds = Date.parse(m[1] + "Z");
  if (!Number.isFinite(seconds) || new Date(seconds).toISOString().slice(0, 19) !== m[1]) return null;
  const fraction = (m[2] ?? "").padEnd(9, "0");
  return BigInt(seconds) * 1_000_000n + BigInt(fraction);
}
const count = (n, max) => Number.isSafeInteger(n) && n >= 0 && n <= max;
const nullableDecimal = (value) => value === null || decimal(value, true);

// validateCISizingSnapshot accepts only the exact reviewed-advisory wire.
// Missing facts are null, never zero; unknown fields and relaxed enums reject
// the whole response so a degraded server cannot show a confident advice.
function validateSizingCohort(s, observed, fail) {
  if (!exactKeys(s, ["policy_version", "advisory_version", "outcome", "scope", "identity", "window", "freshness", "coverage", "samples", "observed", "installed", "cpu", "ram", "uncertainty", "host", "warnings", "disk", "confidence", "confidence_reason", "percentiles", "runner_size", "right_sizing_review", "rejected", "incomparable", "unverifiable", "foreign"]) ||
      typeof s.policy_version !== "string" || !s.policy_version ||
      typeof s.advisory_version !== "string" || !s.advisory_version ||
      !outcomes.includes(s.outcome) ||
      !["unknown", "partial", "complete"].includes(s.coverage) ||
      (s.uncertainty !== "" && s.uncertainty !== "sampled_peak_bound")) fail();
  if (!exactKeys(s.scope, ["source", "repository_id", "workflow_id"]) ||
      typeof s.scope.source !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(s.scope.source) ||
      !decimal(s.scope.repository_id) || !decimal(s.scope.workflow_id)) fail();
  if (!exactKeys(s.identity, ["matrix", "profile", "revision"]) ||
      ![s.identity.matrix, s.identity.profile, s.identity.revision].every((label) => typeof label === "string" && label.length <= 128)) fail();
  if (!exactKeys(s.window, ["from", "as_of", "latest_completion_max_age_ns"]) ||
      !decimal(s.window.latest_completion_max_age_ns)) fail();
  const from = timestamp(s.window.from), asOf = timestamp(s.window.as_of);
  const maxAge = BigInt(s.window.latest_completion_max_age_ns);
  if (from === null || asOf === null || asOf !== observed || asOf - from < maxAge ||
      asOf - from > 30n * 86400n * 1_000_000_000n) fail();
  if (!exactKeys(s.freshness, ["latest_primary_completion", "age_ns", "fresh"]) ||
      typeof s.freshness.fresh !== "boolean" || !decimal(s.freshness.age_ns, true)) fail();
  const latest = s.freshness.latest_primary_completion === null ? null : timestamp(s.freshness.latest_primary_completion);
  const age = BigInt(s.freshness.age_ns);
  if ((latest === null) !== (s.freshness.latest_primary_completion === null) ||
      (latest === null ? age !== 0n : latest < from || asOf - latest !== age) ||
      s.freshness.fresh !== (latest !== null && age <= maxAge) ||
      (["increase_advised", "unchanged"].includes(s.outcome) && (!s.freshness.fresh || s.coverage !== "complete"))) fail();
  if (!exactKeys(s.samples, ["eligible", "primary", "retried", "successful", "at_risk", "unknown", "unsuccessful", "throttled", "oom", "disk_full", "external_builder", "qualifying_cpu", "qualifying_ram"]) ||
      !Object.values(s.samples).every((n) => count(n, 1000)) ||
      s.samples.primary + s.samples.retried !== s.samples.eligible ||
      s.samples.qualifying_cpu > s.samples.successful || s.samples.qualifying_ram > s.samples.successful ||
      s.samples.successful + s.samples.at_risk + s.samples.unknown + s.samples.unsuccessful !== s.samples.primary ||
      [s.samples.throttled, s.samples.oom, s.samples.disk_full, s.samples.external_builder].some(n => n > s.samples.at_risk)) fail();
  if (!exactKeys(s.observed, ["cpu_peak_milli", "ram_peak_bytes", "cpu_saturated", "ram_saturated"]) ||
      !nullableDecimal(s.observed.cpu_peak_milli) || !nullableDecimal(s.observed.ram_peak_bytes) ||
      !count(s.observed.cpu_saturated, 1000) || !count(s.observed.ram_saturated, 1000) ||
      (s.uncertainty === "sampled_peak_bound") !== (s.observed.cpu_peak_milli !== null || s.observed.ram_peak_bytes !== null)) fail();
  if (!exactKeys(s.installed, ["cpu_milli", "ram_bytes"]) ||
      !decimal(s.installed.cpu_milli, true) || !decimal(s.installed.ram_bytes, true)) fail();
  for (const key of ["cpu", "ram"]) {
    const d = s[key];
    if (!exactKeys(d, ["state", "suggested", "reason"]) || !outcomes.includes(d.state)) fail();
    if (d.state === "increase_advised") {
      if (!decimal(d.suggested) || d.reason !== "") fail();
    } else {
      if (d.suggested !== null) fail();
      if (d.state === "unchanged") {
        if (d.reason !== "") fail();
      } else if (!reasons.includes(d.reason)) {
        fail();
      }
    }
  }
  if (!exactKeys(s.host, ["known", "host", "cpu_budget_milli", "cpu_allocated_milli", "cpu_headroom_milli", "ram_budget_bytes", "ram_allocated_bytes", "ram_headroom_bytes", "fit"]) ||
      typeof s.host.known !== "boolean" || typeof s.host.host !== "string" ||
      !["unknown", "fits", "does_not_fit"].includes(s.host.fit)) fail();
  const hostNumbers = [s.host.cpu_budget_milli, s.host.cpu_allocated_milli, s.host.cpu_headroom_milli, s.host.ram_budget_bytes, s.host.ram_allocated_bytes, s.host.ram_headroom_bytes];
  if (s.host.known) {
    if (s.host.host === "" || !hostNumbers.every((n) => decimal(n, true)) || s.host.fit === "unknown") fail();
  } else if (s.host.host !== "" || !hostNumbers.every((n) => n === null)) fail();
  if (!Array.isArray(s.warnings) || s.warnings.length > warnings.length ||
      !s.warnings.every((w) => warnings.includes(w)) || new Set(s.warnings).size !== s.warnings.length) fail();
  if (!exactKeys(s.disk, ["state", "peak_bytes", "suggested_bytes", "samples", "qualified"]) ||
      !["unavailable", "observed"].includes(s.disk.state) ||
      (s.disk.state === "observed") !== (s.disk.peak_bytes !== null) ||
      (s.disk.peak_bytes !== null && !decimal(s.disk.peak_bytes, true)) ||
      !nullableDecimal(s.disk.suggested_bytes) ||
      (s.disk.suggested_bytes !== null && (s.disk.state !== "observed" || BigInt(s.disk.suggested_bytes) <= BigInt(s.disk.peak_bytes))) ||
      !count(s.disk.samples, 1000) || !count(s.disk.qualified, 1000) ||
      s.disk.samples > s.disk.qualified || s.disk.qualified > s.samples.successful ||
      (s.disk.state === "observed") !== (s.disk.samples > 0)) fail();
  if (!confidenceLevels.includes(s.confidence) || typeof s.confidence_reason !== "string" || s.confidence_reason.length > 128 ||
      (s.confidence === "insufficient") !== (s.outcome !== "increase_advised" && s.outcome !== "unchanged")) fail();
  if (!exactKeys(s.percentiles, ["cpu_p50_milli", "cpu_p95_milli", "ram_p50_bytes", "ram_p95_bytes", "disk_p95_bytes"]) ||
      ![s.percentiles.cpu_p50_milli, s.percentiles.cpu_p95_milli, s.percentiles.ram_p50_bytes, s.percentiles.ram_p95_bytes, s.percentiles.disk_p95_bytes].every((n) => nullableDecimal(n)) ||
      (s.percentiles.cpu_p50_milli === null) !== (s.percentiles.cpu_p95_milli === null) ||
      (s.percentiles.ram_p50_bytes === null) !== (s.percentiles.ram_p95_bytes === null) ||
      (s.percentiles.cpu_p50_milli !== null && BigInt(s.percentiles.cpu_p50_milli) > BigInt(s.percentiles.cpu_p95_milli)) ||
      (s.percentiles.ram_p50_bytes !== null && BigInt(s.percentiles.ram_p50_bytes) > BigInt(s.percentiles.ram_p95_bytes)) ||
      (s.observed.cpu_peak_milli === null) !== (s.percentiles.cpu_p95_milli === null) ||
      (s.observed.ram_peak_bytes === null) !== (s.percentiles.ram_p95_bytes === null)) fail();
  const tier = s.runner_size;
  if (!exactKeys(tier, ["state", "current", "recommended", "cpu_milli", "ram_bytes", "disk_bytes", "reason"]) ||
      !tierStates.includes(tier.state) || typeof tier.current !== "string" || tier.current.length > 128 ||
      typeof tier.recommended !== "string" || tier.recommended.length > 128 || typeof tier.reason !== "string" || tier.reason.length > 128 ||
      ![tier.cpu_milli, tier.ram_bytes, tier.disk_bytes].every((n) => nullableDecimal(n)) ||
      (tier.state === "tier_advised") !== (tier.recommended !== "" && tier.state !== "current_sufficient") ||
      (tier.state === "current_sufficient" && (tier.recommended === "" || tier.cpu_milli !== null || tier.ram_bytes !== null || tier.disk_bytes !== null)) ||
      (tier.state === "tier_advised" && (tier.cpu_milli === null || tier.ram_bytes === null)) ||
      (tier.state === "unavailable" && tier.recommended !== "")) fail();
  if (!exactKeys(s.right_sizing_review, ["state", "reason"]) ||
      !rightSizingStates.includes(s.right_sizing_review.state) || typeof s.right_sizing_review.reason !== "string" || s.right_sizing_review.reason.length > 128 ||
      (s.right_sizing_review.state === "review_candidate" && (s.confidence !== "high" || s.outcome !== "unchanged"))) fail();
  if (!Array.isArray(s.rejected) || s.rejected.length > 1000) fail();
  for (const r of s.rejected) {
    if (!exactKeys(r, ["source", "repository_id", "workflow_id", "run_id", "attempt", "job_id", "reason"]) ||
        typeof r.source !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(r.source) ||
        !decimal(r.repository_id) || !decimal(r.workflow_id) || !decimal(r.run_id) || !decimal(r.attempt) || !decimal(r.job_id) ||
        !rejectionReasons.includes(r.reason) ||
        // Rejection records must stay inside the authorized scope.
        r.source !== s.scope.source || r.repository_id !== s.scope.repository_id || r.workflow_id !== s.scope.workflow_id) fail();
  }
  if (!count(s.incomparable, 1000) || !count(s.unverifiable, 1000) || !count(s.foreign, 1000)) fail();
}

export function validateCISizingSnapshot(value) {
  const fail = () => { throw new Error("CI sizing response unavailable."); };
  if (!exactKeys(value, ["state", "sizing"], ["observed_at", "cohorts"])) fail();
  if (value.state === "unavailable") {
    if (Object.hasOwn(value, "observed_at") || Object.hasOwn(value, "cohorts") || value.sizing !== null) fail();
    return value;
  }
  const observed = timestamp(value.observed_at);
  if (value.state !== "observed" || observed === null || !object(value.sizing)) fail();
  validateSizingCohort(value.sizing, observed, fail);
  if (Object.hasOwn(value, "cohorts")) {
    if (!Array.isArray(value.cohorts) || value.cohorts.length < 1 || value.cohorts.length > 16) fail();
    const seen = new Set();
    for (const cohort of value.cohorts) {
      validateSizingCohort(cohort, observed, fail);
      const key = [cohort.scope.source, cohort.scope.repository_id, cohort.scope.workflow_id, cohort.identity.matrix, cohort.identity.profile, cohort.identity.revision].join(":");
      if (seen.has(key)) fail();
      seen.add(key);
    }
    const first = value.cohorts[0];
    if (JSON.stringify(first) !== JSON.stringify(value.sizing)) fail();
  }
  return value;
}

export async function readCISizingBody(response, signal) {
  return validateCISizingSnapshot(await readCIHealthJSON(response, signal, maxSize));
}

export function ciSizingFresh(value, now) {
  return ciHealthFresh(value, now);
}
export function ciSizingLease(value, wall, monotonic) {
  return ciHealthLease(value, wall, monotonic);
}
export function ciSizingLeaseRemaining(value, lease, wall, monotonic) {
  return ciHealthLeaseRemaining(value, lease, wall, monotonic);
}

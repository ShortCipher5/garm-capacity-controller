import React, {useEffect, useRef, useState} from "react";
import {ciSizingLease, ciSizingLeaseRemaining} from "./ci-health-sizing-client.js";

const stateText = {
  unreviewed: "Not reviewed",
  increase_advised: "Increase advised",
  unchanged: "No change advised",
  needs_manual_review: "Needs manual review",
  needs_risk_or_outcome_review: "Needs risk or outcome review",
  cohort_incomplete: "Cohort incomplete",
  coverage_unavailable: "Coverage unavailable",
  insufficient_history: "Insufficient history",
  stale_history: "Stale history",
};
const reasonText = {
  not_reviewed: "Cohort comparability has not been independently reviewed.",
  incomplete_cohort_coverage: "The reviewed cohort is not complete over the comparable history.",
  risk_evidence_present: "Risk evidence (throttling, OOM, disk-full or external-builder work) requires review.",
  unsuccessful_jobs_present: "Unsuccessful jobs are present in the reviewed cohort.",
  outcome_or_risk_unknown: "Outcome or risk review evidence is missing for some samples.",
  insufficient_primary_attempts: "Too few independent primary attempts.",
  insufficient_history_span: "The reviewed history does not span enough time.",
  missing_metric_coverage: "Metric coverage is incomplete; a missing sample is not low usage.",
  no_fresh_primary_completion: "No recent confirmed primary completion; the reviewed history is stale.",
  change_exceeds_reviewed_bound: "The implied change exceeds the reviewed advisory bounds.",
  within_oscillation_suppression_band: "The increase is inside the oscillation-suppression band and is withheld.",
};
const warningText = {
  sustained_cpu_pressure: "Sustained CPU pressure: at least half of the qualifying samples nearly saturated the installed CPU profile.",
  sustained_ram_pressure: "Sustained memory pressure: at least half of the qualifying samples nearly saturated the installed memory profile.",
  insufficient_spare_capacity: "Insufficient spare capacity: one additional runner at the advised size would consume more than half of the reported CPU or memory headroom.",
};
const rejectionText = {
  incomparable_identity: "different matrix, profile or revision",
  profile_changed: "changed runner profile shape",
  stale: "outside the review window (stale)",
  duplicate: "conflicting duplicate execution",
  ambiguous_workload: "jobs in the same attempt without distinct workload identities",
};
const confidenceText = {
  insufficient: "Insufficient confidence",
  low: "Low confidence (minimum gate met)",
  moderate: "Moderate confidence",
  high: "High confidence",
};
const confidenceReasonText = {
  cohort_review_incomplete: "The cohort has not yet met the sample, span, coverage, freshness and risk-review gates.",
  minimum_samples_span_and_coverage: "At least 20 clean primary runs across 7+ days with 90%+ metric coverage.",
  thirty_samples_ten_days_95pct_coverage: "At least 30 clean primary runs across 10+ days with 95%+ metric coverage.",
  forty_samples_fourteen_days_full_coverage: "At least 40 clean primary runs across 14+ days with 100% CPU and memory coverage.",
};
const rightSizingText = {
  not_candidate: "Not a smaller-size review candidate",
  review_candidate: "Candidate for manual smaller-size review",
};
const rightSizingReasonText = {
  requires_high_confidence_cohort: "Requires a high-confidence cohort (40+ clean primary runs, 14+ days, full coverage).",
  risk_or_unsuccessful_outcomes_present: "Risk or unsuccessful outcomes are present.",
  increase_advised_or_blocked: "An increase is advised or the cohort is blocked.",
  p95_usage_not_below_half_of_installed: "p95 CPU or memory usage is not below half of the installed profile.",
  sustained_low_p95_requires_manual_multi_window_review: "This window showed low p95 CPU and memory use. Verify comparable usage across multiple clean windows before considering a smaller size.",
};
const tierReasonText = {
  cohort_review_incomplete: "Cohort review is incomplete.",
  no_configured_tier_fits_target: "No configured active runner size fits the observed target. Define a larger size profile if needed.",
  installed_tier_meets_observed_target: "The installed runner size already meets the observed target.",
  smallest_configured_tier_meets_observed_target: "Smallest configured active runner size that meets the observed CPU, memory and disk target.",
};

export function ciSizingNavigationAvailable(enabled, read) {
  // Render eligibility only; the same-origin route authorizes every read.
  return enabled === true && typeof read === "function";
}

function At({value}) {
  return <time dateTime={value}>{value.slice(0, 19).replace("T", " ")} UTC</time>;
}
function displayAge(nanoseconds) {
  const n = BigInt(nanoseconds);
  const sec = n / 1_000_000_000n;
  if (sec < 60n) return `${sec} s`;
  const h = sec / 3600n;
  const d = sec / 86400n;
  if (d > 0n) return `${d} d ${(sec % 86400n) / 3600n} h`;
  if (h > 0n) return `${h} h ${(sec % 3600n) / 60n} min`;
  return `${sec / 60n} min`;
}
function Dimension({label, dimension, unit}) {
  return <div>
    <dt>{label}</dt>
    <dd>
      <strong>{stateText[dimension.state] ?? "Unknown"}</strong>
      {dimension.suggested !== null && <> — suggested <code>{dimension.suggested}</code> {unit}</>}
      {dimension.reason !== "" && <span className="muted"> {reasonText[dimension.reason] ?? dimension.reason}</span>}
    </dd>
  </div>;
}

// CISizingAdvisory renders one validated advisory snapshot. It has no apply
// action by construction: nothing here writes pool settings, caps, routing
// or allocations, and suggestions are kept separate from saved settings.
export function CISizingAdvisory({snapshot}) {
  const sizing = snapshot.sizing;
  const {freshness, samples} = sizing;
  const additionalRunnerFit = sizing.advisory_version === "job-sizing-advisory/v2";
  const warnings = additionalRunnerFit ? sizing.warnings : sizing.warnings.filter((warning) => warning !== "insufficient_spare_capacity");
  const rejectedByReason = {};
  for (const rejection of sizing.rejected) {
    rejectedByReason[rejection.reason] = (rejectedByReason[rejection.reason] ?? 0) + 1;
  }
  return (
    <div className="ci-sizing-advisory" data-ci-sizing-advisory="">
      <p><strong>Reviewed through:</strong> <At value={sizing.window.as_of} />
        {" "}({sizing.coverage} coverage; policy <code>{sizing.policy_version}</code>, model <code>{sizing.advisory_version}</code>)</p>
      <p className="muted">
        Workflow <code>{sizing.scope.workflow_id}</code>, repository <code>{sizing.scope.repository_id}</code>, source <code>{sizing.scope.source}</code>
        {sizing.identity.matrix !== "" && <>, matrix <code>{sizing.identity.matrix}</code></>}
        {" "}— profile <code>{sizing.identity.profile || "unknown"}</code>, revision <code>{sizing.identity.revision || "unknown"}</code>.
        {sizing.identity.matrix
          ? " Distinct matrix cohorts and changed runner profiles are never combined."
          : " Workflow-wide aggregate for this profile revision. Individual job definitions and matrix legs may differ across runs. Only runner-local usage is measured. Verify comparability and exclude external builds before acting."}
      </p>
      <dl className="ci-health-facts">
        <div><dt>Outcome</dt><dd><strong>{stateText[sizing.outcome] ?? "Unknown"}</strong></dd></div>
        <div><dt>Eligible samples</dt><dd>{sizing.samples.eligible} ({sizing.samples.successful} successful primary, {sizing.samples.retried} retried)</dd></div>
        {(samples.at_risk + samples.unknown + samples.unsuccessful > 0) && <div>
          <dt>Primary attempts requiring review</dt>
          <dd>{samples.at_risk} at risk, {samples.unknown} with unknown outcome or risk, {samples.unsuccessful} otherwise unsuccessful</dd>
        </div>}
        {samples.at_risk > 0 && <div>
          <dt>Risk signals</dt>
          <dd>{samples.throttled} throttled, {samples.oom} out of memory, {samples.disk_full} disk full, {samples.external_builder} external build. One attempt can have several signals.</dd>
        </div>}
        <div><dt>Metric coverage</dt><dd>{samples.successful > 0
          ? <>CPU {samples.qualifying_cpu}/{samples.successful}, memory {samples.qualifying_ram}/{samples.successful} qualifying</>
          : <span className="muted">No successful primary attempts with verified risk checks.</span>}</dd></div>
        <div><dt>Observed CPU peak</dt><dd>{sizing.observed.cpu_peak_milli === null ? <span className="muted">Unknown (no qualifying measurement)</span> : <><code>{sizing.observed.cpu_peak_milli}</code> millicores ({sizing.observed.cpu_saturated} near-saturated samples)</>}</dd></div>
        <div><dt>Observed memory peak</dt><dd>{sizing.observed.ram_peak_bytes === null ? <span className="muted">Unknown (no qualifying measurement)</span> : <><code>{sizing.observed.ram_peak_bytes}</code> bytes ({sizing.observed.ram_saturated} near-saturated samples)</>}</dd></div>
        <div><dt>Profile at execution</dt><dd>{sizing.installed.cpu_milli === "0" && sizing.installed.ram_bytes === "0" ? <span className="muted">Unknown</span> : <><code>{sizing.installed.cpu_milli}</code> millicores, <code>{sizing.installed.ram_bytes}</code> bytes</>}</dd></div>
        <div><dt>Freshness</dt><dd>{freshness.latest_primary_completion === null ? <span className="muted">No confirmed primary completion in the eligible samples</span> : <><At value={freshness.latest_primary_completion} /> ({displayAge(freshness.age_ns)} old at review{freshness.fresh ? ", fresh" : ", stale"})</>}</dd></div>
        <div><dt>Confidence</dt><dd><strong>{confidenceText[sizing.confidence] ?? "Insufficient confidence"}</strong> <span className="muted">— {confidenceReasonText[sizing.confidence_reason] ?? sizing.confidence_reason}</span></dd></div>
        <div><dt>CPU p50 / p95</dt><dd>{sizing.percentiles.cpu_p95_milli === null ? <span className="muted">Unknown (no qualifying measurement)</span> : <><code>{sizing.percentiles.cpu_p50_milli}</code> / <code>{sizing.percentiles.cpu_p95_milli}</code> millicores (nearest-rank over qualifying primary runs)</>}</dd></div>
        <div><dt>Memory p50 / p95</dt><dd>{sizing.percentiles.ram_p95_bytes === null ? <span className="muted">Unknown (no qualifying measurement)</span> : <><code>{sizing.percentiles.ram_p50_bytes}</code> / <code>{sizing.percentiles.ram_p95_bytes}</code> bytes (sampled peaks)</>}</dd></div>
        {sizing.percentiles.disk_p95_bytes !== null && <div><dt>Disk p95</dt><dd><code>{sizing.percentiles.disk_p95_bytes}</code> bytes (attributable volume gauge)</dd></div>}
      </dl>
      {sizing.uncertainty === "sampled_peak_bound" &&
        <p className="muted">Observed peaks are sampled-interval values; a sampled peak is not a complete upper bound for unmeasured load. Recommendations are upward-only: reductions are never applied or suggested as targets automatically, and sustained low usage only flags a cohort for manual multi-window review.</p>}
      <h4>Recommendation</h4>
      <dl className="ci-health-facts">
        <Dimension label="CPU" dimension={sizing.cpu} unit="millicores" />
        <Dimension label="Memory" dimension={sizing.ram} unit="bytes" />
        <div><dt>Runner size</dt><dd>
          {sizing.runner_size.state === "tier_advised"
            ? <>Switch review target: <code>{sizing.runner_size.current || "current"}</code> → <strong><code>{sizing.runner_size.recommended}</code></strong> ({sizing.runner_size.cpu_milli} mCPU, {sizing.runner_size.ram_bytes} bytes RAM{sizing.runner_size.disk_bytes !== null && <>, {sizing.runner_size.disk_bytes} bytes disk</>})</>
            : sizing.runner_size.state === "current_sufficient"
              ? <>Keep <code>{sizing.runner_size.recommended}</code></>
              : <span className="muted">Unavailable</span>}
          {" "}<span className="muted">— {tierReasonText[sizing.runner_size.reason] ?? sizing.runner_size.reason}</span>
        </dd></div>
        <div><dt>Smaller-size review</dt><dd>
          <strong>{rightSizingText[sizing.right_sizing_review.state] ?? "Not a smaller-size review candidate"}</strong>
          {" "}<span className="muted">— {rightSizingReasonText[sizing.right_sizing_review.reason] ?? sizing.right_sizing_review.reason}</span>
        </dd></div>
      </dl>
      {sizing.host.known ? <>
        <h4>Host budget context</h4>
        <p className="muted">Caller-supplied display context for host <code>{sizing.host.host}</code>. It is not admission authority and does not prove spare capacity.</p>
        <dl className="ci-health-facts">
          <div><dt>CPU budget / used / headroom</dt><dd><code>{sizing.host.cpu_budget_milli}</code> / <code>{sizing.host.cpu_allocated_milli}</code> / <code>{sizing.host.cpu_headroom_milli}</code> millicores</dd></div>
          <div><dt>Memory budget / used / headroom</dt><dd><code>{sizing.host.ram_budget_bytes}</code> / <code>{sizing.host.ram_allocated_bytes}</code> / <code>{sizing.host.ram_headroom_bytes}</code> bytes</dd></div>
        </dl>
        {additionalRunnerFit && sizing.host.fit === "does_not_fit"
          ? <p role="alert" className="ci-sizing-fit-failure"><strong>One additional runner does not fit the supplied host headroom.</strong> This includes any advised increase and assumes no existing runner is freed.</p>
          : additionalRunnerFit && sizing.host.fit === "fits"
            ? <p className="muted">One additional runner at the reviewed size, including any advised increase, fits the supplied host headroom. No existing runner is assumed to be freed. This comparison covers CPU and memory only. Check disk capacity separately.</p>
            : <p className="muted">Fit for one additional runner cannot be assessed.</p>}
      </> : <p className="muted">Host budget and headroom context unavailable; fit cannot be assessed.</p>}
      {warnings.length > 0 && <>
        <h4>Warnings</h4>
        <ul>{warnings.map((warning) => <li key={warning}>{warningText[warning] ?? warning}</li>)}</ul>
      </>}
      <h4>Disk</h4>
      {sizing.disk.state === "observed"
        ? <p>Observed disk usage peak <code>{sizing.disk.peak_bytes}</code> bytes across {sizing.disk.samples} of {sizing.disk.qualified} qualifying samples with independently attributable disk gauges.
          {sizing.disk.suggested_bytes !== null && <> Suggested volume floor with 25% headroom: <code>{sizing.disk.suggested_bytes}</code> bytes (advisory only).</>}</p>
        : <p className="muted">Disk advice unavailable: no independently attributable disk data supports it.</p>}
      {(sizing.incomparable > 0 || sizing.unverifiable > 0 || sizing.foreign > 0 || sizing.rejected.length > 0) && <>
        <h4>Not combined</h4>
        <p className="muted">
          {sizing.incomparable > 0 && <>{sizing.incomparable} in-scope {sizing.incomparable === 1 ? "candidate was" : "candidates were"} incomparable (different matrix, profile or revision) and {sizing.incomparable === 1 ? "was" : "were"} not combined. </>}
          {sizing.rejected.length > 0 && <>Rejected: {Object.entries(rejectedByReason).map(([reason, count], index) => <span key={reason}>{index > 0 && ", "}{count} {rejectionText[reason] ?? reason}</span>)}. </>}
          {sizing.unverifiable > 0 && <>{sizing.unverifiable} {sizing.unverifiable === 1 ? "candidate had" : "candidates had"} an unverifiable identity and {sizing.unverifiable === 1 ? "was" : "were"} omitted; its identifiers are not retained. </>}
          {sizing.foreign > 0 && <>{sizing.foreign} out-of-scope {sizing.foreign === 1 ? "candidate was" : "candidates were"} omitted; out-of-scope (cross-tenant) identifiers are never retained or displayed.</>}
        </p>
      </>}
    </div>
  );
}

// Only an explicit user click during the authorized dashboard session reads
// the optional route; expiry clears the view without auto-refresh.
export function CISizingPanel({enabled, read}) {
  const [view, setView] = useState(null);
  const [cohortIndex, setCohortIndex] = useState(0);
  const request = useRef(null);
  const owner = useRef(null);
  const refreshGeneration = useRef(0);
  const available = ciSizingNavigationAvailable(enabled, read);
  owner.current = available ? read : null;
  const current = view?.owner === read ? view : null;
  const snapshot = current?.snapshot;
  const lease = current?.lease;
  const state = current?.state ?? "idle";

  useEffect(() => () => {
    request.current?.abort();
    request.current = null;
  }, [available, read]);

  useEffect(() => {
    if (!snapshot) return;
    let timeout;
    const expire = () => {
      clearTimeout(timeout);
      const remaining = ciSizingLeaseRemaining(snapshot, lease);
      if (remaining < 1) {
        setView((current) => current?.lease === lease ? {owner: current.owner, state: "expired"} : current);
      } else {
        timeout = setTimeout(expire, Math.floor(remaining));
      }
    };
    expire();
    document.addEventListener("visibilitychange", expire);
    return () => {
      clearTimeout(timeout);
      document.removeEventListener("visibilitychange", expire);
    };
  }, [snapshot, lease]);

  function currentView() {
    return owner.current === read && refreshGeneration.current === current?.generation &&
      ciSizingLeaseRemaining(snapshot, lease) > 0;
  }

  async function refresh() {
    if (!available) return;
    request.current?.abort();
    const generation = ++refreshGeneration.current;
    const controller = new AbortController();
    request.current = controller;
    setView({owner: read, state: "loading"});
    setCohortIndex(0);
    try {
      const result = await read({signal: controller.signal});
      if (request.current !== controller || controller.signal.aborted) return;
      if (!result) {
        setView({owner: read, state: "unavailable"});
        return;
      }
      const wall = Date.now(), monotonic = performance.now();
      const lease = ciSizingLease(result, wall, monotonic);
      if (!lease) {
        setView({owner: read, state: "unavailable"});
        return;
      }
      setView({owner: read, state: "observed", snapshot: result, lease, generation});
    } catch {
      if (request.current === controller && !controller.signal.aborted) setView({owner: read, state: "unavailable"});
    } finally {
      if (request.current === controller) request.current = null;
    }
  }

  if (!available) return null;
  const cohorts = snapshot?.cohorts ?? (snapshot ? [snapshot.sizing] : []);
  const selectedIndex = cohortIndex < cohorts.length ? cohortIndex : 0;
  const activeSnapshot = snapshot && cohorts.length > 1
    ? {...snapshot, sizing: cohorts[selectedIndex]}
    : snapshot;
  return (
    <section className="card ci-health-sizing" id="ci-health-sizing" aria-labelledby="ci-health-sizing-heading">
      <div className="section-heading">
        <h2 id="ci-health-sizing-heading">Runner sizing (advisory)</h2>
        <button type="button" disabled={state === "loading"} onClick={refresh}>{snapshot ? "Refresh sizing snapshot" : "Load sizing snapshot"}</button>
      </div>
      <p className="muted">Read-only advisory runner-size recommendations based on measured jobs grouped by workflow and profile revision. Advisory only: this view leaves every scaling setting unchanged, has no apply action, and never routes jobs or resizes runners automatically.</p>
      <p className="muted">The fleet snapshot shows up to 16 recently observed groups. Where verified matrix identities exist, each leg is shown separately.</p>
      <div role="status">
        {state === "loading" && "Reading advisory runner sizing…"}
        {state === "unavailable" && "Advisory runner sizing is unavailable. Snapshots expire after two minutes and can be unavailable between polls. Retry after the next collection and check for recorded jobs with measured usage."}
        {state === "expired" && "The sizing snapshot expired. Load a new snapshot to view it."}
      </div>
      {activeSnapshot && cohorts.length > 1 && (
        <p>
          <label htmlFor="ci-sizing-cohort">Comparable workflow cohort </label>
          <select id="ci-sizing-cohort" value={selectedIndex} onChange={(event) => setCohortIndex(Number(event.target.value))}>
            {cohorts.map((cohort, index) => (
              <option key={[cohort.scope.source, cohort.scope.repository_id, cohort.scope.workflow_id, cohort.identity.matrix, cohort.identity.profile, cohort.identity.revision].join(":")} value={index}>
                repo {cohort.scope.repository_id} · workflow {cohort.scope.workflow_id} · {cohort.identity.matrix || "workflow-wide"} · {cohort.identity.profile || "unknown"} rev {cohort.identity.revision || "unknown"} ({stateText[cohort.outcome] ?? cohort.outcome})
              </option>
            ))}
          </select>
        </p>
      )}
      {activeSnapshot && ciSizingLeaseRemaining(activeSnapshot, lease) > 0 && <CISizingAdvisory key={`${current.generation}:${selectedIndex}`} snapshot={activeSnapshot} />}
    </section>
  );
}

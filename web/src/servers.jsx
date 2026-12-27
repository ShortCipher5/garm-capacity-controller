import {CapacityWorksheet} from "./server-worksheet.jsx";
import {ServerProgress} from "./server-progress.jsx";
import {FairStatus} from "./fair-use.jsx";
import {ReplacementReview} from "./server-rehearsal.jsx";
import {profileBottleneck} from "./server-rehearsal.js";
import {discoveryBaseline,discoveryChanges} from "./continuity.js";
import {PrivatePlan} from "./private-plan.jsx";
import {CommissioningHandoff} from "./commissioning-handoff.jsx";
import { usageScope } from "./usage-client.js";
import { followHistory, watchUsage } from "./usage-follow.js";
import {NativeEnrollment} from "./native-enrollment.jsx";
import {OverheadCollection} from "./overhead-collection.jsx";
import { SSHTargetRegistration } from "./ssh-targets.jsx";
import { SSHInventory } from "./ssh-inventory.jsx";
import { ConnectionManager } from "./connections.jsx";
import React, { useEffect, useRef, useState } from "react";
import { EnrollmentOutcomeUnknown, connectedBudgetFits, connectedEnrollmentStatus, fetchProfileDiscovery, enrollHost, matchesEnrollmentReview } from "./discovery-client.js";
import { hostBudgetGuidance, assessBudget, runnerMix, runnerProfileMaximum, DIMENSIONS, RUNNER_PRESETS, plannedRunnerLimit, reviewedRunnerBudget, runnerPlanningReviewWindow } from "./host-budget.js";
import { Usage } from "./usage-bars.jsx";
import { Management } from "./management.jsx";
import { drainView } from "./lifecycle.js";
import { RunnerDiskHealth } from "./runner-disk-health.jsx";
import { FleetObservationPanel } from "./fleet-observations.jsx";
import { ServerRunnerStates } from "./server-runner-states.jsx";
import { UsageChart, USAGE_DIMENSIONS, formatSampleAge } from "./usage-chart.jsx";

const fmt = (n) => n.toLocaleString();
const date = (value) => new Date(value).toLocaleString();
const total = (value, unit) => (value === undefined ? `unknown ${unit}` : `${fmt(value)} ${unit}`);
const displayHistoryLimit = 500;
const dayMillis = 24 * 60 * 60 * 1000;
const recentGuestSampleMillis = 3 * 60 * 1000;
const utcHours = Array.from({ length: 24 }, (_, hour) => String(hour).padStart(2, "0"));

export function UsagePanel({ host, readUsage, follow, onFollow, activeFollow }) {
  const [samples, setSamples] = useState(undefined);
  const [error, setError] = useState("");
  const [dimension, setDimension] = useState(USAGE_DIMENSIONS[0][0]);
  const [source, setSource] = useState("");
  const [followState, setFollowState] = useState("");
  const [historyDay, setHistoryDay] = useState("");
  const [historyHour, setHistoryHour] = useState("");
  const [, setClock] = useState(0);
  const panel = useRef(null);
  const initial = useRef(null);
  const followFailure = useRef(false);
  const latest = useRef({ day: "", hour: "", samples: undefined });
  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    initial.current = controller;
    if (latest.current.day !== historyDay || latest.current.hour !== historyHour) {
      latest.current = { day: historyDay, hour: historyHour, samples: undefined };
    }
    if (!latest.current.samples?.length) setSamples(undefined);
    setError("");
    const bounds = {};
    if (historyDay) {
      // The picker is UTC. The SQLite query bounds both edges, and the
      // subsecond end includes final-second samples at full wire precision.
      bounds.since = `${historyDay}T${historyHour || "00"}:00:00Z`;
      bounds.until = `${historyDay}T${historyHour || "23"}:59:59.999999999Z`;
    }
    readUsage(host, { ...bounds, limit: displayHistoryLimit, order: "recent", signal: controller.signal })
      .then((history) => {
        if (cancelled) return;
        const next = followHistory(latest.current.samples, history);
        if (next.state === "unavailable" && latest.current.samples?.length) {
          setError("No valid newer usage history is available. Showing the last recorded observations.");
          return;
        }
        latest.current.samples = next.samples ?? [];
        setSamples(latest.current.samples);
      })
      .catch((failure) => { if (!cancelled && !controller.signal.aborted) setError(failure instanceof Error ? failure.message : "Usage history is unavailable."); })
      .finally(() => { if (initial.current === controller) initial.current = null; });
    return () => { cancelled = true; controller.abort(); };
  }, [host, readUsage, historyDay, historyHour]);

  const latestSelected = samples?.findLast(sample => sample.source === source) ?? samples?.at(-1);
  const newestAt = Date.parse(latestSelected?.sampled_at);
  const currentSample = !historyDay && !error && !["failed", "unavailable"].includes(followState) &&
    newestAt <= Date.now() && Date.now() < newestAt + recentGuestSampleMillis;
  useEffect(() => {
    if (!currentSample) return;
    const timer = setTimeout(() => setClock(generation => generation + 1), Math.max(0, newestAt + recentGuestSampleMillis - Date.now()));
    return () => clearTimeout(timer);
  }, [newestAt, currentSample]);

  useEffect(() => {
    if (!follow || historyDay) {
      followFailure.current = false;
      setFollowState("");
      return;
    }
    // Manual overview refresh replaces readUsage. That rebind must not
    // resume automatic reads after this host's opted-in follow failed.
    if (followFailure.current || !panel.current || !activeFollow) return;
    setFollowState("");
    if (typeof IntersectionObserver !== "function") {
      setFollowState("unsupported");
      return;
    }
    let visible = false;
    const watcher = watchUsage({
      slot: activeFollow,
      failure: followFailure,
      eligible: () => {
        if (!visible || document.visibilityState !== "visible" || !panel.current?.isConnected) return false;
        const r = panel.current.getBoundingClientRect();
        return r.bottom > 0 && r.right > 0 && r.top < window.innerHeight && r.left < window.innerWidth;
      },
      // Leave manual snapshot reads independent. Do not start another read
      // for this card until its initial/manual request has unwound.
      read: signal => initial.current
        ? Promise.resolve(undefined)
        : readUsage(host, { limit: displayHistoryLimit, order: "recent", signal }),
      onResult: history => {
        if (history === undefined) return;
        const next = followHistory(latest.current.samples, history);
        latest.current.samples = next.samples;
        setSamples(next.samples ?? []);
        setError("");
        setFollowState(next.state);
      },
      onError: () => setFollowState("failed"),
    });
    const observer = new IntersectionObserver(([entry]) => {
      visible = entry?.isIntersecting === true;
      watcher.sync();
    });
    observer.observe(panel.current);
    document.addEventListener("visibilitychange", watcher.sync);
    return () => {
      document.removeEventListener("visibilitychange", watcher.sync);
      observer.disconnect();
      watcher.close();
    };
  }, [host, readUsage, follow, activeFollow, historyDay]);
  const now = new Date();
  const today = now.toISOString().slice(0, 10);
  const oldestDay = new Date(now.getTime() - 7 * dayMillis).toISOString().slice(0, 10);
  const pickDay = (selection) => {
    if (selection === historyDay || (selection && (selection < oldestDay || selection > today))) return;
    setSamples(undefined);
    setError("");
    setHistoryDay(selection);
    setHistoryHour("");
  };
  return (
    <div className="usage-panel" ref={panel}>
      <div className="usage-panel-heading">
        <h3>Resource observations</h3>
        {samples && samples.length > 0 && (
          <select aria-label="Usage metric" value={dimension} onChange={(event) => setDimension(event.target.value)}>
            {USAGE_DIMENSIONS.map(([key, label, unit]) => <option key={key} value={key}>{label} · {unit}</option>)}
          </select>
        )}
      </div>
      <div className="usage-history-controls">
        <label>History date (UTC) <input type="date" value={historyDay} min={oldestDay} max={today} onChange={event => pickDay(event.target.value)} /></label>
        {historyDay && <label>History hour (UTC) <select value={historyHour} onChange={event => {
          setSamples(undefined);
          setError("");
          setHistoryHour(event.target.value);
        }}>
          <option value="">All day</option>
          {utcHours.map(hour => <option key={hour} value={hour}>{hour}:00</option>)}
        </select></label>}
        {historyDay && <button type="button" className="quiet" onClick={() => pickDay("")}>Show latest</button>}
        {onFollow && <label><input type="checkbox" checked={follow === true && !historyDay} disabled={Boolean(historyDay)} onChange={onFollow} /> Follow observations</label>}
      </div>
      {follow && !historyDay && <p className="muted" role="status">{{
        failed: "Follow stopped after a read failure. Any chart is recorded history, not current data. Turn off and back on to retry.",
        unavailable: "Latest observation unavailable. Any chart is recorded history, not current data.",
        unchanged: "No newer observation was recorded. Showing recorded history, not current data.",
        unsupported: "Automatic refresh needs viewport detection. Use Refresh snapshot.",
      }[followState] ?? "Refreshes recorded observations about once a minute while this card is visible."}</p>}
      {samples === undefined && !error && <p className="muted">Loading resource observations…</p>}
      {!samples?.length && <p className="muted">{usageScope(samples)}</p>}
      <p className="muted">Sampling cadence and interval coverage are not supplied. Each point is a recorded observation. The chart keeps gaps between samples.</p>
      {samples?.length > 0 && <p className="muted">{historyDay ? `History for ${historyDay}${historyHour ? ` at ${historyHour}:00` : ""} UTC.` : currentSample ? "Recent observation." : "Recorded history. Current observations are unavailable."} {samples.length === displayHistoryLimit ? `Showing the latest ${displayHistoryLimit} samples in this view.` : `${samples.length} recorded ${samples.length === 1 ? "sample" : "samples"}.`}</p>}
      {error && <p className="error" role="status">{error}</p>}
      {samples && samples.length === 0 && (
        <p className="empty">{historyDay ? "No observations were recorded in this time range." : "Usage history unavailable: no measured samples exist for this host."}</p>
      )}
      {samples && samples.length > 0 && (
        <UsageHistoryDetail samples={samples} dimension={dimension} source={source} onSourceChange={setSource} absoluteTime={follow || Boolean(historyDay)} now={now} />
      )}
    </div>
  );
}
// The bounded history response is chronological. Group on exact source IDs
// rather than treating a collector change as a change in resource load.
export function UsageHistoryDetail({ samples, dimension, source, onSourceChange, now = new Date(), absoluteTime = false }) {
  if (!samples.length) return null;
  const groups = new Map();
  for (const sample of samples) {
    if (!groups.has(sample.source)) groups.set(sample.source, []);
    groups.get(sample.source).push(sample);
  }
  const selectedSource = groups.has(source) ? source : samples[samples.length - 1].source;
  const visible = groups.get(selectedSource);
  const latest = visible[visible.length - 1];
  const selected = USAGE_DIMENSIONS.find(([key]) => key === dimension) ?? USAGE_DIMENSIONS[0];
  return (
    <>
      {groups.size > 1 && (
        <label>
          Observation source{" "}
          <select value={selectedSource} onChange={(event) => onSourceChange(event.target.value)}>
            {Array.from(groups, ([id, rows]) => (
              <option key={id} value={id}>{id} ({rows.length})</option>
            ))}
          </select>
        </label>
      )}
      <p className="muted">{usageScope(visible)}</p>
      {selectedSource === "guest-state-v2" && (
        <p className="muted">Project disk observations can include shared devices and do not establish backing-store pressure.</p>
      )}
      <p><strong>{fmt(latest[selected[0]])} {selected[2]}</strong> at the last plotted sample · {visible.length} {visible.length === 1 ? "point" : "points"} from this source</p>
      <div className="chart">
        <div className="chart-key">
          <span className="dot" aria-hidden="true" />
          <span>{selected[1]} — recorded, not allocated</span>
          <span className="muted">Last sample <time dateTime={latest.sampled_at}>{absoluteTime ? latest.sampled_at : formatSampleAge(now, latest.sampled_at)}</time> · source {selectedSource}</span>
        </div>
        <UsageChart samples={visible} dimension={selected[0]} label={selected[1]} unit={selected[2]} />
      </div>
    </>
  );
}
export function ServerCard({ host, readUsage, readFleetHistory, onManage, follow, onFollow, activeFollow }) {
  const drain = drainView(host.drain_assessment);
  const bound = host.backend_binding_status === "bound_observation";
  const observed = bound && host.observation_fresh;
  return (
    <article id={"server-" + host.id} className="card host" data-host={host.id}>
      <div className="host-heading">
        <div className="host-icon" aria-hidden="true">▤</div>
        <div>
          <h3>{host.id}{host.metadata?.label ? ` · ${host.metadata.label}` : ""}</h3>
          <span className="muted">Configured mode: {host.mode}</span>
        </div>
        <span className={`pill ${host.new_claims_paused || !observed ? "amber" : "green"}`}>
          {host.new_claims_paused ? "New claims paused" : "New claims allowed at snapshot"}
        </span>
      </div>
      <p>Backend connection observation: {observed
        ? (host.last_observed_healthy ? "Healthy" : "Unhealthy")
        : (bound ? "Unavailable or stale" : "Unverified")}
      {observed && !host.observation_valid_until && " at snapshot"}
      {bound && Date.parse(host.observed_at) > 0 && <> · Last observed <time dateTime={host.observed_at}>{date(host.observed_at)}</time></>}
      </p>
      {observed && host.observation_valid_until && <p className="muted">Observation expires <time dateTime={host.observation_valid_until}>{date(host.observation_valid_until)}</time>.</p>}
      <p className="muted">Backend binding: {bound
        ? "Authenticated daemon observed"
        : (host.backend_binding_status === "legacy_scope_import_required" ? "Qualified scope import required" : "Unbound")}</p>
      {host.metadata && (host.metadata.notes || host.metadata.eligible_groups?.length > 0) && (
        <div className="host-metadata" aria-label="Server operator metadata">
          {host.metadata.notes && <p className="muted">Operator notes: {host.metadata.notes}</p>}
          {host.metadata.eligible_groups?.length > 0 && <p className="muted">Eligible groups: <code>{host.metadata.eligible_groups.join(", ")}</code></p>}
        </div>
      )}
      {onManage && <a href="#management" onClick={() => onManage(host.id)}>Manage {host.id} in Ledger policy management</a>}
      {host.mode === "draining" && <p className="drain-warning">Drain requested. Existing runners may still receive jobs. {drain ? `${drain.tracked} tracked allocation(s) still charged.` : "Allocation status unavailable."} <a href="#lifecycle">Inspect retirement blockers</a>.</p>}
      <Usage allocation={host} />
      <ServerRunnerStates host={host} />
      <p className="detected-line">
        <span className="muted">Backend-reported totals from last discovery:</span>{" "}
        {host.detected ? (
          <strong>
            CPU {fmt(host.detected.cpu_millis)} millicores · Memory {fmt(host.detected.ram_mib)} MiB · Disk {host.detected.disk_mib > 0 ? fmt(host.detected.disk_mib) + " MiB" : "unknown"} · Runners not measured by discovery
          </strong>
        ) : (
          <strong>unknown — no discovery totals recorded for this host</strong>
        )}
      </p>
      {host.detected && <p className="muted">These totals do not verify whole-host capacity or current headroom.</p>}
      <FairStatus host={host}/>
      {host.cpu_cap_millis ? (
        <p className="muted">CPU fair-use cap: {fmt(host.cpu_cap_millis)} millicores. Display only; admission does not enforce it.</p>
      ) : null}
      {!host.observation_fresh && <p className="drain-warning">Stale or unavailable observation. Health here is the last recorded observation, not live state.</p>}
      <UsagePanel key={host.id} host={host.id} readUsage={readUsage} follow={follow} onFollow={onFollow} activeFollow={activeFollow} />
      {readFleetHistory && <FleetObservationPanel host={host.id} readHistory={readFleetHistory} />}
      <RunnerDiskHealth readings={host.runner_disk_health} projected={host.diskRows} />
    </article>
  );
}
function ProjectGuestUsage({ utilization }) {
  if (!utilization || utilization.source !== "guest-state") {
    return <p>Project guest usage unknown — no supported guest-state observation was reported.</p>;
  }
  const partial = (utilization.errors?.length ?? 0) > 0;
  const displayCounter = (value, unit) => partial && value === 0 ? "unknown" : fmt(value) + " " + unit;
  return (
    <>
      <p>
        {partial ? "Partial project guest observations" : "Project guest observations"}: CPU {displayCounter(utilization.cpu_cumulative_millis, "ms cumulative")} · Memory {displayCounter(utilization.ram_used_mib, "MiB used")} · Disk {displayCounter(utilization.disk_used_mib, "MiB used")} · {fmt(utilization.guests)} guest(s) contributing
      </p>
      {partial && <p className="drain-warning">Positive values are observed subtotals, not complete project totals. Missing measurements are unknown, not zero.</p>}
      <p className="muted">These observations are not whole-host load or per-job usage. For disk usage, shared volumes may be counted more than once.</p>
      <p className="drain-warning">CPU is cumulative time since each guest started, not a rate or a percentage. An interval rate needs complete samples from the same guest counter lifetimes.</p>
    </>
  );
}
function ConnectedCapabilityView({ capability }) {
  if (!capability) return null;
  return <section aria-label="Reviewed connected enrollment capability">
    <h4>Reviewed connected enrollment capability</h4>
    <p>Connector role: <code>{capability.connector_role}</code>. Pool <code>{capability.storage_pool}</code> uses <code>{capability.storage_driver}</code>.</p>
    <p>Backend totals: CPU {fmt(capability.cpu_millis_total)} millicores · Memory {fmt(capability.ram_mib_total)} MiB · Pool {fmt(capability.pool_mib_total)} MiB total, {fmt(capability.pool_mib_used)} MiB used.</p>
    <p>{capability.storage_driver === "dir"
      ? "Directory storage was observed. Guarded placement requires separate commissioning and physical capacity checks."
      : "ZFS was observed; this does not qualify guarded Tier 1 scaling."} Placement remains disabled.</p>
  </section>;
}

export function DiscoveryResultView({ result }) {
  const inventoryUnavailable = result.blockers.includes("guest_inventory_unavailable");
  const unmanaged = inventoryUnavailable ? 0 : result.guests.filter((guest) => !guest.managed).length;
  const guidance = hostBudgetGuidance(result);
  return (
    <div className="discovery-result" role="status">
      <h3>Discovery observation · {result.profile_id}</h3>
      <p className="muted">
        Observed {date(result.observed_at)} · authenticated daemon observation {result.identity.observation_available ? "available" : "unavailable or unsupported"}
        {result.identity.server_version ? ` · version ${result.identity.server_version}` : ""} · stored binding: {result.identity.stored_binding_class}
      </p>
      {result.totals ? (
        <p>
          Backend-reported totals ({result.totals.complete ? "complete" : "incomplete — one or more totals unknown"}): CPU {total(result.totals.cpu_millis, "millicores")} · Memory {total(result.totals.ram_mib, "MiB")} · Disk {total(result.totals.disk_mib, "MiB")}
          {result.totals.disk_mib_used !== undefined ? ` (${fmt(result.totals.disk_mib_used)} MiB used)` : ""}
          {result.totals.storage_pool ? ` · Storage pool ${result.totals.storage_pool}: ${total(result.totals.storage_pool_disk_mib, "MiB")}${result.totals.storage_pool_disk_mib_used !== undefined ? ` (${fmt(result.totals.storage_pool_disk_mib_used)} MiB used)` : ""}` : ""}
        </p>
      ) : (
        <p>Backend totals unknown — no resource totals were reported during this run.</p>
      )}
      {result.totals && <p className="muted">These resource observations do not verify whole-host capacity, current headroom or runner limits.</p>}
      <ConnectedCapabilityView capability={connectedEnrollmentStatus(result)?.capability} />
      <ProjectGuestUsage utilization={result.utilization} />
      {unmanaged > 0 && (
        <p className="drain-warning" data-unmanaged={unmanaged}>{unmanaged} unmanaged guest(s) observed without runner-controller attribution: the shared limit may not cover them.</p>
      )}
      <h4>Suggested budget — advisory only, never applied</h4>
      <p className="muted">Budget suggestions leave system headroom and account for observed guests. They are estimates, not measurements of free capacity.</p>
      {guidance.budget.disk_mib === undefined && (
        <p className="muted">No disk budget was suggested. Review the runner storage pool and discovery warnings before entering any manual budget.</p>
      )}
      <div className="table-wrap">
        <table aria-label="Workload-aware suggested budget">
          <thead><tr><th>Resource</th><th>Host system reserve</th><th>Suggested runner budget</th></tr></thead>
          <tbody>
            {[["CPU", "cpu_millis", "millicores"], ["Memory", "ram_mib", "MiB"], ["Disk", "disk_mib", "MiB"]].map(([label, key, unit]) =>
              <tr key={key}><th scope="row">{label}</th><td>{guidance.reserve[key] === undefined ? "Not estimated" : `${fmt(guidance.reserve[key])} ${unit}`}</td><td>{guidance.budget[key] === undefined ? "Not suggested" : `${fmt(guidance.budget[key])} ${unit}`}</td></tr>)}
          </tbody>
        </table>
      </div>
      <p>Runner count is not derivable from host totals. Review local services, provider fair-use limits and workloads before overriding the suggestion.</p>
      <ul className="warning-list">{guidance.warnings.map(warning => <li key={warning}>{warning}</li>)}</ul>
      <h4>Observed guests{!inventoryUnavailable && <> <small className="muted">{result.guests.length}</small></>}</h4>
      {inventoryUnavailable ? (
        <p className="drain-warning">Guest inventory unavailable; the number of guests is unknown.</p>
      ) : result.guests.length === 0 ? (
        <p className="empty">No guests observed in the bounded inventory.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Guest</th><th>Status</th><th>Attribution</th><th>Controller · Pool · Reservation</th><th>CPU · millicores</th><th>Memory · MiB</th><th>Root disk · MiB</th></tr>
            </thead>
            <tbody>
              {result.guests.map((guest) => (
                <tr key={guest.name}>
                  <td><strong>{guest.name}</strong></td>
                  <td>{guest.status}</td>
                  <td>{guest.managed ? "Managed runner" : "Unmanaged"}</td>
                  <td className="muted">{guest.controller || "unknown"}{guest.pool ? ` · ${guest.pool}` : ""}{guest.reservation ? ` · ${guest.reservation}` : ""}</td>
                  <td>{guest.cpu_millis === undefined ? "unknown" : fmt(guest.cpu_millis)}</td>
                  <td>{guest.ram_mib === undefined ? "unknown" : fmt(guest.ram_mib)}</td>
                  <td>{guest.root_disk_mib === undefined ? "unknown" : fmt(guest.root_disk_mib)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {result.warnings.length > 0 && (
        <>
          <h4>Warnings</h4>
          <ul className="warning-list">{result.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul>
        </>
      )}
      {result.blockers.length > 0 && (
        <>
          <h4>Blockers — no enrollment, activation or qualification is implied</h4>
          <ul className="warning-list">{result.blockers.map((blocker) => <li key={blocker}>{blocker}</li>)}</ul>
        </>
      )}
    </div>
  );
}
export function BudgetPlanner({ result, budget, onChange, allowPlan = true, connected = null }) {
  const guidance = hostBudgetGuidance(result);
  const sizes = result.proposal ? result.proposal.sizes : RUNNER_PRESETS;
  const [counts, setCounts] = useState(() => sizes.map(() => 0));
  const mix = sizes.length ? runnerMix(budget, sizes, counts) : { unknown: true };
  const warnings = assessBudget(result, budget, guidance);
  const [now, setNow] = useState(Date.now);
  const reviewWindow = runnerPlanningReviewWindow(result);
  const observed = reviewWindow?.observed, expires = reviewWindow?.expires;
  useEffect(() => {
    let timer;
    function update() {
      const current = Date.now();
      setNow(current);
      const transition = current < observed ? observed : expires;
      if (current < transition) timer = setTimeout(update, Math.min(transition - current, 2147483647));
    }
    update();
    return () => clearTimeout(timer);
  }, [observed, expires]);
  const reviewedBudget = reviewedRunnerBudget(result, now);
  const reviewedExceeded = reviewedBudget && mix.totals ? DIMENSIONS.filter(key => mix.totals[key] > reviewedBudget[key]) : [];
  const plannedLimit = allowPlan ? plannedRunnerLimit(result, budget, counts, now) : undefined;
  const reviewFresh = reviewWindow && now >= observed && now < expires;
  return <div className="budget-planner">
    <h4>Plan shared runner capacity</h4>
    {connected ? <p>Reviewed enrollment limits after reserves: {fmt(connected.limits.cpu_millis)} millicores, {fmt(connected.limits.ram_mib)} MiB RAM and {fmt(connected.limits.disk_mib)} MiB from the named pool. These bounds do not guarantee admission.</p> :
      <p>Suggested system reserve: 10% per dimension, with minimum headroom of 1 vCPU, 2 GiB RAM and 10 GiB disk (capped at host totals). Observed guest limits are also reserved. Adjust these proposed budgets for your workload.</p>}
    <div className="budget-fields">
      {[["cpu_millis", "cpu", "Budget CPU millicores"], ["ram_mib", "ram", "Budget memory MiB"], ["disk_mib", "disk", "Budget disk MiB"], ["runners", "runners", "Budget runners"]].map(([key, name, label]) =>
        <label key={key}>{label}<input aria-label={label} name={name} type="number" min={connected ? 1 : 0} max={connected?.limits[key] ?? Number.MAX_SAFE_INTEGER} step="1" value={budget[key]} onChange={event => onChange({...budget, [key]:event.target.value})} required /></label>)}
    </div>
    <ul className="warning-list">{guidance.warnings.map(warning => <li key={warning}>{warning}</li>)}</ul>
    {warnings.length > 0 && <div role="status"><strong>Budget needs review</strong><ul>{warnings.map(warning => <li key={warning}>{warning}</li>)}</ul></div>}
    <p>{result.proposal?.size_source === "saved-profiles" ? "Saved runner-size profiles from this discovery review are shown below; edits elsewhere require fresh discovery." : result.proposal?.size_source === "unavailable" ? "Saved runner-size profiles are unavailable. Refresh discovery before planning a mix." : "Illustrative runner sizes below are planning presets, not saved profiles."} Each maximum uses one size alone and only the budget named in that column. The entered budget may exceed the reviewed recommendation; copying a total requires fitting both. Mix planning does not save counts, change profiles or provision runners. Manage custom sizes in Runner profiles.</p>
    {sizes.some(size => size.disk_mib === 0) && <p className="drain-warning">A saved profile has unconstrained disk. Define a positive disk size before using it for a bounded mix estimate.</p>}
    <div className="table-wrap"><table><thead><tr><th>Size</th><th>CPU / RAM / disk</th><th>Maximum under entered budget</th><th>Maximum under reviewed recommendation alone</th><th>Planned count</th></tr></thead><tbody>
      {sizes.map((profile,index) => <tr key={profile.name}><td>{profile.name}</td><td>{profile.cpu_millis / 1000} vCPU / {profile.ram_mib / 1024} GiB / {profile.disk_mib / 1024} GiB</td><td>{mix.fits?.[index] ?? "unknown"}</td><td>{runnerProfileMaximum(reviewedBudget, profile) ?? "Unavailable"}</td><td><input aria-label={`${profile.name} planned count`} type="number" min="0" step="1" value={counts[index]} onChange={event => setCounts(counts.map((count,i) => i === index ? event.target.value : count))} /></td></tr>)}
    </tbody></table></div>
    <details><summary>What limits each size?</summary>
      <p>Entered budget including slot limit, before a mix. Discovery recommendations include guest and reserve allowances. Confirm filesystem headroom and inodes separately before commissioning.</p>
      {sizes.map(p=>{
        const fit=profileBottleneck(budget,{...p,runners:1});
        return <p key={p.name}>{p.name} · {fit?fit.count+" theoretical slots · "+fit.axes.join(", ")+" binds first":"Unknown until all dimensions are bounded"}</p>;
      })}
    </details>
    <p role="status">{mix.unknown ? "Mix unavailable: enter explicit positive CPU, RAM and disk budgets." : mix.invalid ? "Enter valid whole-number counts." : `Combined mix: ${mix.totals.cpu_millis} millicores, ${mix.totals.ram_mib} MiB RAM, ${mix.totals.disk_mib} MiB disk. ${mix.exceeds.length ? "Exceeds shared budget: " + mix.exceeds.join(", ") : "Within the entered resource budget; not an admission guarantee."}`}</p>
    {reviewedExceeded.length > 0 && <p className="drain-warning">The mix exceeds the reviewed recommendation: {reviewedExceeded.join(", ")}. Reduce the mix before copying its count.</p>}
    {Number(budget.runners) < counts.reduce((sum,count) => sum + Number(count),0) && <p className="drain-warning">Planned count exceeds the entered runner count limit.</p>}
    <button type="button" disabled={plannedLimit === undefined} onClick={() => {
      // Recheck expiry on click even when a background-tab timer was delayed.
      const fresh = Date.now();
      const limit = allowPlan ? plannedRunnerLimit(result, budget, counts, fresh) : undefined;
      setNow(fresh);
      if (limit !== undefined) onChange({...budget, runners: limit});
    }}>Use planned total as runner limit</button>
    <p>{reviewFresh ? "This only fills the runner limit in this form; it does not save the mix or enroll the host." : "Refresh discovery to copy a planned total. You can still edit the runner limit manually."}</p>
    <p>Runner count limit is separate. Set it to cover the desired mix; zero CPU, RAM or runner budget blocks new claims. Planning does not transfer or free existing allocations.</p>
  </div>;
}
function EnrollForm({ result, connected, busy, locked, allowPlan, existingHosts, onSubmit, onCancel }) {
  const [previousHost, setPreviousHost] = useState("");
  const candidates = connected ? existingHosts.filter(host => host.mode === "disabled") : [];
  const existing = candidates.find(host => host.id === previousHost);
  const [budget, setBudget] = useState(() => {
    const proposed = hostBudgetGuidance(result).budget;
    const offered = key => proposed[key] === undefined
      ? ""
      : connected ? Math.min(proposed[key], connected.limits[key]) : proposed[key];
    return {cpu_millis:offered("cpu_millis"),ram_mib:offered("ram_mib"),disk_mib:offered("disk_mib"),runners:0};
  });
  return (
    <form className="enroll-form" onSubmit={(event) => onSubmit(event, result)}>
      <h4>{existing ? "Re-enroll disabled host" : "Enroll as a new ledger host"}</h4>
      <p className="drain-warning">{connected
        ? "Connected enrollment records a disabled host. Placement and guarded scaling have separate prerequisites."
        : "Enrollment records a disabled or draining host budget. It never adopts or rewrites an existing host, and it is not activation: enabling stays a separate reviewed action after qualification."}</p>
      {locked && <p className="drain-warning">Enrollment paused. Verify the original receipt below before sending another request.</p>}
      <fieldset disabled={locked} style={{border:0,padding:0,margin:0,minWidth:0}}>
      {candidates.length>0 && <label>Enrollment target<select value={previousHost} disabled={busy} onChange={e=>setPreviousHost(e.target.value)}>
        <option value="">Enroll a new host</option>
        {candidates.map(host=><option key={host.id} value={host.id}>Re-enroll {host.id}</option>)}
      </select></label>}
      {existing ? <>
        <p>Confirm the same approved connector, daemon and storage identity after revocation. Re-enrollment preserves this host’s existing budget.</p>
        <input type="hidden" name="name" value={existing.id}/>
        <input type="hidden" name="reenroll" value="yes"/>
        {[["cpu","cpu_millis"],["ram","ram_mib"],["disk","disk_mib"],["runners","runners"]].map(([name,key])=>
          <input key={name} type="hidden" name={name} value={existing.budget[key] ?? 0}/>) }
        <p>{existing.budget.cpu_millis} millicores · {existing.budget.ram_mib} MiB memory · {existing.budget.disk_mib || 0} MiB disk · {existing.budget.runners} runners</p>
      </> : <>
        <label>New host name<input aria-label="New host name" name="name" defaultValue={result.profile_id} required maxLength={256} /></label>
        <BudgetPlanner result={result} budget={budget} onChange={setBudget} allowPlan={allowPlan && !busy} connected={connected} />
      </>}
      {connected ? <p>Initial host mode: <strong>Disabled</strong>. Enter positive CPU, RAM, disk and runner budgets within the reviewed limits.</p> :
        <label>Initial host mode<select aria-label="Initial host mode" name="mode" defaultValue="disabled"><option value="disabled">Disabled: pause new claims</option><option value="draining">Draining</option></select></label>}
      <label>Enrollment management token<input aria-label="Enrollment management token" name="token" type="password" autoComplete="off" spellCheck={false} required disabled={busy} /></label>
      <p className="muted">Used once and cleared on submission. Known proposed budgets are prefilled after headroom and observed workload allowance; unknown dimensions remain blank for manual review. The server checks that this discovery review is current, unused and fresh. Complete detected totals are recorded without marking the host healthy.</p>
      <button className="primary" type="submit" disabled={busy || (connected && !connectedBudgetFits(
        existing?.budget || Object.fromEntries(Object.entries(budget).map(([key,value])=>[key,Number(value)])), connected.limits))}>{busy ? "Enrolling…" : existing ? "Re-enroll host" : "Enroll host"}</button>
      <button className="quiet" type="button" disabled={busy} onClick={onCancel}>Cancel enrollment</button>
      </fieldset>
    </form>
  );
}
function DiscoveryDrift({baseline,result}) {
  const changes=discoveryChanges(baseline,result);
  return <p role="status">{!changes?"Previous target differs. Start a fresh inspection.":changes.length?
    "Changes since inspection · "+changes.join(" · ")+". Recheck the target and reserve calculation.":
    "No change in comparable reported fields. Verify identity and any unknown resources separately."}</p>;
}
function EnrollmentAction({result,busy,managementEnabled,enrolling,existingHosts,onOpen,onSubmit,onCancel}) {
  const [, refreshClock]=useState(0);
  const connected=connectedEnrollmentStatus(result);
  const expires=connected?.expires;
  useEffect(()=>{
    const wait=expires-Date.now();
    if (!Number.isFinite(wait) || wait<=0) return;
    const wake=setTimeout(()=>refreshClock(value=>value+1),Math.min(wait,2147483647));
    return ()=>clearTimeout(wake);
  },[result,expires]);
  if (connected?.reason) {
    const message=connected.reason==="review" ? "A fresh durable discovery review is required. Run discovery again." :
      connected.reason==="headroom" ? "The reviewed CPU, RAM or pool headroom leaves no safe runner budget." :
        "The connected capability or pool headroom could not be verified.";
    return <p className="drain-warning">Guided enrollment unavailable. {message} Placement remains disabled.</p>;
  }
  return enrolling
    ? <EnrollForm result={result} connected={connected} busy={busy} locked={!managementEnabled} allowPlan={managementEnabled} existingHosts={existingHosts} onSubmit={onSubmit} onCancel={onCancel} />
    : <button className="quiet" type="button" disabled={busy || !managementEnabled} onClick={onOpen}>Enroll this host</button>;
}

export function Servers({ data, scopes, scaling=undefined, displayHosts = data.hosts, readOnboarding, readUsage, readFleetHistory, readHostLifecycle, refresh, readOverheadRefresh, readNativeEnrollment }) {
  const [inventoryHint, setInventoryHint]=useState(null);
  const [sshObservation, setSSHObservation]=useState(null);
  const [followingHost, setFollowingHost] = useState("");
  const activeFollow = useRef(undefined);
  useEffect(() => {
    if (followingHost && !data.hosts.some(host => host.id === followingHost)) setFollowingHost("");
  }, [data.hosts, followingHost]);
  const [profiles, setProfiles] = useState(null);
  const [baselines,setBaselines]=useState({});
  const [journey,setJourney]=useState("Inspect only"),[target,setTarget]=useState("")
  const [discoveryHint, setDiscoveryHint] = useState(null);
  const [loadedForHint, setLoadedForHint] = useState(null);
  const [results, setResults] = useState({});
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [enrolling, setEnrolling] = useState("");
  const [unconfirmedEnrollment, setUnconfirmedEnrollment] = useState(null);
  const [confirmedHost, setConfirmedHost] = useState("");
  const [progressHost, setProgressHost] = useState("");
  const [policyTarget, setPolicyTarget] = useState(null);
  const mounted = useRef(true), generation = useRef(0), active = useRef(null), token = useRef(null);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; generation.current++; active.current?.abort(); if (token.current) token.current.value = ""; };
  }, []);
  function acceptDiscoveryHint(profile) {
    setDiscoveryHint(profile ? {profile} : null);
    setLoadedForHint(null);
  }
  async function loadProfiles() {
    if (active.current) return;
    const current = ++generation.current;
    const requestedHint = discoveryHint;
    setBusy(true); setMessage(""); setLoadedForHint(null);
    try {
      const view = await readOnboarding();
      if (mounted.current && current === generation.current) {
        setProfiles(view);
        setLoadedForHint(requestedHint);
      }
    } catch (error) {
      if (mounted.current && current === generation.current) setMessage(error.message);
    } finally { if (mounted.current && current === generation.current) setBusy(false); }
  }
  async function discover(profile) {
    if (active.current || !token.current) return;
    const credential = token.current.value;
    if (!credential) { setMessage("Enter the management token to authorize this discovery."); return; }
    const controller = new AbortController(); active.current = controller;
    const current = ++generation.current;
    const timeout = setTimeout(() => controller.abort(), 15000);
    setBusy(true); setMessage(""); setEnrolling(""); setTarget(profile); setConfirmedHost("");
    // A failed repeat inspection must not leave the earlier review actionable.
    if (results[profile]) setBaselines(prev=>({...prev,[profile]:discoveryBaseline(results[profile])}));
    setResults(prev=>({...prev,[profile]:undefined}));
    try {
      const result = await fetchProfileDiscovery(credential, profile, { signal: controller.signal });
      if (mounted.current && current === generation.current) setResults((previous) => ({ ...previous, [profile]: result }));
    } catch (error) {
      if (mounted.current && current === generation.current) setMessage(error.message);
    } finally {
      clearTimeout(timeout); active.current = null;
      if (token.current) token.current.value = "";
      if (mounted.current && current === generation.current) setBusy(false);
    }
  }
  async function enroll(event, result) {
    event.preventDefault();
    if (active.current || unconfirmedEnrollment || !data.management_enabled) return;
    const form = new FormData(event.currentTarget);
    const credential = String(form.get("token") || "");
    event.currentTarget.elements.token.value = "";
    const name = String(form.get("name")).trim();
    const budget = Object.fromEntries(["cpu", "ram", "disk", "runners"].map((key) => [key === "cpu" ? "cpu_millis" : key === "ram" ? "ram_mib" : key === "disk" ? "disk_mib" : "runners", Number(form.get(key))]));
    const connected = connectedEnrollmentStatus(result);
    if (connected && (connected.reason || !connectedBudgetFits(budget, connected.limits))) {
      setMessage("Connected enrollment requires a fresh verified review and positive budgets within its limits.");
      return;
    }
    const controller = new AbortController(); active.current = controller;
    const current = ++generation.current;
    const timeout = setTimeout(() => controller.abort(), 15000);
    setBusy(true); setMessage("");
    try {
      if (!result.review) throw new Error("Discovery review unavailable. Refresh discovery before enrolling.");
      await enrollHost(credential, { name, budget, review: result.review, mode: connected ? "disabled" : String(form.get("mode")) }, { signal: controller.signal });
      if (mounted.current && current === generation.current) {
        setEnrolling("");
        setUnconfirmedEnrollment(null);
        setProgressHost(name);
        setConfirmedHost(name);
        const action = form.get("reenroll") === "yes" ? "re-enrolled" : "enrolled";
        setMessage(`Host ${name} ${action} using the reviewed discovery snapshot. It remains paused. Review placement prerequisites in Ledger policy management.`);
        await refresh();
      }
    } catch (error) {
      if (mounted.current && current === generation.current) {
        if(error instanceof EnrollmentOutcomeUnknown) setUnconfirmedEnrollment({name, review:result.review});
        setMessage(error.message);
      }
    } finally {
      clearTimeout(timeout); active.current = null;
      if (mounted.current && current === generation.current) setBusy(false);
    }
  }
  async function checkEnrollment() {
    if (!unconfirmedEnrollment || active.current) return;
    const {name, review} = unconfirmedEnrollment;
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const status = await readHostLifecycle(name, {signal:controller.signal});
      if (!mounted.current || controller.signal.aborted) return;
      if (status?.host_id !== name || !matchesEnrollmentReview(status.enrollment_review, review)) {
        throw new Error("A matching original enrollment receipt is unavailable.");
      }
      setMessage(`Verified the original enrollment of ${name} using discovery review ${review.id}. Current server mode is ${status.mode}.`);
      setUnconfirmedEnrollment(null);
      setProgressHost(name);
      setConfirmedHost(name);
      setEnrolling("");
      await refresh();
    } catch {
      if (mounted.current) setMessage("A matching original enrollment receipt could not be verified. Check the server and its enrollment history before another enrollment.");
    } finally {
      clearTimeout(timeout);
      active.current = null;
      if (mounted.current) setBusy(false);
    }
  }
  return (
    <section id="servers">
      <div className="section-heading">
        <h2>Servers <small>{data.hosts.length}</small></h2>
        <span className="muted">Backend-reported totals, resource observations and explicit enrollment</span>
      </div>
      <CapacityWorksheet data={data} hosts={displayHosts} scaling={scaling} scopes={scopes}/>
      <ServerProgress data={data} hosts={displayHosts} selected={progressHost} onSelect={setProgressHost} read={readHostLifecycle} onManage={setPolicyTarget}/>
      {data.fleet_console ? <CommissioningHandoff fleet={data.fleet_console}/> : <>
      <SSHTargetRegistration onDiscoveryHint={acceptDiscoveryHint} sshObservation={sshObservation}
        onInventoryHint={hint=>{setInventoryHint(hint);setSSHObservation(null);}}/>
      <SSHInventory key={inventoryHint?.review_digest || "inventory"} hint={inventoryHint} onObservation={setSSHObservation}/>
      <NativeEnrollment read={readNativeEnrollment} onRecorded={refresh}/>
      <OverheadCollection read={readOverheadRefresh} onRecorded={refresh}/>
      {data.management_enabled && <ConnectionManager onChanged={()=>{setResults({});setEnrolling("");setProfiles(null);setLoadedForHint(null)}} />}
      <div className="card management" id="server-discovery">
        <h2>Server discovery</h2>
        <div className="daily-controls"><label>Setup path <select value={journey} onChange={e=>setJourney(e.target.value)}>{["Inspect only","Fresh install","Existing host"].map(x=><option key={x}>{x}</option>)}</select></label>
        <label>Planned connection <select value={target} onChange={e=>setTarget(e.target.value)}><option value="">Load and select a profile</option>{profiles?.profiles.map(p=><option key={p.id}>{p.id}</option>)}</select></label></div>
        <PrivatePlan kind="server" disabled={busy} selection={target?[{target,journey,baseline:discoveryBaseline(results[target])||baselines[target]||null,step:results[target]?"inspected":"pending"}]:[]} onResume={async ([plan])=>{
           if(active.current||busy||unconfirmedEnrollment)return "Resolve the current operation before resuming."
           const current=++generation.current
           setBusy(true)
           try{
           const live=await readOnboarding()
           if(!mounted.current||current!==generation.current)return "Setup has changed. Check the current selection."
           setLoadedForHint(null)
           setProfiles(live);setResults({});setTarget("");setEnrolling("")
           if(!live.profiles.some(p=>p.id===plan.target))return "Target absent or access changed. Review connections."
           setBaselines(plan.baseline?{[plan.target]:plan.baseline}:{});setTarget(plan.target);setJourney(plan.journey)
           return "Prior step "+plan.step+". Verify the current target and inventory again. Review existing enrollment before applying changes."
           }finally{if(mounted.current&&current===generation.current)setBusy(false)}
        }}/>
        {target&&<p>{!results[target]?"Inspect the selected target first.":journey==="Inspect only"?"Inspection complete. No placement requested.":journey==="Existing host"?"Check prior bindings and monitoring receipt. Monitoring does not enroll capacity.":"Review prerequisites, reserves and disabled enrollment."}</p>}
        <p>Choose an approved connection to inspect CPU, memory and storage. Read-only discovery never applies configuration. Enroll with a reviewed budget and keep placement disabled or draining.</p>
        <p className="drain-warning">No discovery observation is physical-hardware, whole-project, parent-quota or capacity qualification.</p>
        {discoveryHint && (loadedForHint!==discoveryHint
          ? <p>Load current discovery profiles to check the connector suggested by Add Server. No profile has been selected.</p>
          : !profiles?.profiles.some(entry=>entry.id===discoveryHint.profile)
            ? <p>The profile suggested by Add Server is not in the current discovery list. Nothing was selected.</p>
            : <p>The matching connector is marked below. Discover it explicitly; this hint does not authorize enrollment.</p>)}
        {discoveryHint && profiles && <button className="quiet" type="button" disabled={busy} onClick={loadProfiles}>Refresh discovery profiles</button>}
        {!profiles ? (
          <button className="quiet" type="button" disabled={busy} onClick={loadProfiles}>{busy ? "Working…" : "Load discovery profiles"}</button>
        ) : (
          <div className="discovery-controls">
            {profiles.profiles.length === 0 ? (
              <p className="empty">No allowlisted onboarding profiles are configured on this server.</p>
            ) : (
              <>
                <label>Discovery management token<input aria-label="Discovery management token" ref={token} type="password" autoComplete="off" spellCheck={false} disabled={busy || !data.management_enabled} /></label>
                {!data.management_enabled && <p className="error">Discovery requires the separately authorized management role, which is unavailable on this server.</p>}
                <p className="muted">Used for each explicit run and cleared after it. A read token cannot authorize discovery.</p>
                <ul className="profile-rows">
                  {profiles.profiles.map((entry) => (
                    <li key={entry.id}>
                      <strong>{entry.id}</strong>
                      {discoveryHint && loadedForHint===discoveryHint && entry.id===discoveryHint.profile &&
                        <span className="muted"> · Suggested by Add Server</span>}
                      <button className="quiet" type="button" disabled={busy || !data.management_enabled} onClick={() => discover(entry.id)}>{busy ? "Working…" : `Discover ${entry.id}`}</button>
                      {results[entry.id] && (
                        <div className="profile-result">
                          <DiscoveryResultView result={results[entry.id]} />
                          {baselines[entry.id] && <DiscoveryDrift baseline={baselines[entry.id]} result={results[entry.id]}/>}
                          {results[entry.id].identity.stored_binding_class==="match_observed"&&<p>Existing binding observed. Check the original enrollment and monitoring receipts before reviewing any replacement.</p>}
                          <EnrollmentAction result={results[entry.id]} busy={busy} managementEnabled={data.management_enabled === true && !unconfirmedEnrollment} existingHosts={data.hosts}
                            enrolling={enrolling === entry.id} onOpen={()=>{setEnrolling(entry.id);setMessage("");setConfirmedHost("");}} onSubmit={enroll} onCancel={()=>setEnrolling("")} />
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              </>
            )}
          </div>
        )}
        {message && <p role="status">{message}</p>}
        {confirmedHost && !unconfirmedEnrollment && <a href="#server-progress" onClick={() => setProgressHost(confirmedHost)}>Continue setup for {confirmedHost}</a>}
        {unconfirmedEnrollment && !busy && <div>
          <p>Original discovery review for {unconfirmedEnrollment.name}: <code>{unconfirmedEnrollment.review.id}</code>.</p>
          {readHostLifecycle && <button className="quiet" type="button" onClick={checkEnrollment}>Check original enrollment receipt</button>}
          <details><summary>Cannot recover this receipt?</summary>
            <p>Verify the original host and review in the enrollment journal with the administrator before a new discovery. Clearing this local form cannot cancel, undo or confirm an earlier write.</p>
            <button className="quiet" type="button" onClick={()=>{
              if(active.current)return;
              setUnconfirmedEnrollment(null);setResults({});setEnrolling("");setConfirmedHost("");
              setMessage("Local reviews cleared. Confirm the earlier outcome independently and inspect again before any new enrollment.");
            }}>Clear local reviews after independent reconciliation</button>
          </details>
        </div>}
      </div>
      </>}
      <Management data={{...data, hosts:displayHosts}} refresh={refresh} hostRequest={policyTarget} readHostLifecycle={readHostLifecycle} />
      {data.hosts.length>1&&<ReplacementReview data={{...data,hosts:displayHosts}} scaling={scaling} read={readHostLifecycle}/>}
      {data.hosts.length === 0 ? (
        <p className="empty">No hosts configured in this ledger.</p>
      ) : (
        <div className="hosts">
          {displayHosts.map((host) => <ServerCard key={host.id} host={host} readUsage={readUsage} readFleetHistory={readFleetHistory}
            follow={followingHost === host.id} activeFollow={activeFollow}
            onFollow={event => setFollowingHost(event.target.checked ? host.id : "")} onManage={data.management_enabled || data.fleet_policy_generation
            ? id => setPolicyTarget({ host: id })
            : undefined} />)}
        </div>
      )}
    </section>
  );
}

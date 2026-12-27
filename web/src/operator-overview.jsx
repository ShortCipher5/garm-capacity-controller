import {matchedRelease} from "./lane-evidence.js";
import React, { useEffect, useState } from "react";

import {completeRunnerStates} from "./server-runner-states.jsx";

const resources = [
  ["cpu_millis", "CPU"], ["ram_mib", "RAM"], ["disk_mib", "disk"], ["runners", "runner slots"],
];
const preferenceKey = "garm.console.notifications.v1";
const defaults = { percent: 90, health: true, held: true };

function preferences() {
  try {
    const saved = JSON.parse(window.localStorage.getItem(preferenceKey));
    if ([70, 80, 90, 100].includes(saved?.percent) &&
        typeof saved.health === "boolean" && typeof saved.held === "boolean") {
      return { percent: saved.percent, health: saved.health, held: saved.held };
    }
  } catch { /* A private browser can still use session-only settings. */ }
  return defaults;
}

function budgetMessage(limit, used, threshold) {
  if (!limit || !used) return "";
  return resources.filter(([key]) => Number.isSafeInteger(limit[key]) && Number.isSafeInteger(used[key]) &&
    limit[key] > 0 && BigInt(used[key]) * 100n >= BigInt(limit[key]) * BigInt(threshold))
    .map(([, label]) => label).join(", ");
}

export function FleetAttention({ data, hosts = data.hosts, scaling, settings, setSettings, groupReaderAvailable }) {
  const alerts = [];
  const fleet = budgetMessage(data.global?.budget, data.global?.allocated, settings.percent);
  if (fleet) alerts.push(["Fleet", "At least " + settings.percent + "% of the declared budget is reserved (" + fleet + "). Review outstanding charges.", "lifecycle"]);
  let healthy = 0, unhealthy = 0, storageUnknown = 0;
  for (const host of hosts) {
    const target = "server-" + encodeURIComponent(host.id);
    if (host.backend_binding_status === "bound_observation" && host.observation_fresh) {
      if (host.last_observed_healthy) healthy++;
      else unhealthy++;
    }
    const rows = host.diskRows ?? [];
    if (!rows.length || rows.some(row => row.state === "stale")) storageUnknown++;
    for (const row of rows) {
      if (row.state === "stale") {
        if (settings.health) alerts.push([host.id, "Runner storage reading expired for " + row.pool + ". Check the filesystem monitor.", target]);
        continue;
      }
      const high = (free, total) => (BigInt(total) - BigInt(free)) * 100n >= BigInt(total) * BigInt(settings.percent);
      const pressure = [high(row.availableBytes,row.totalBytes) && "bytes", high(row.availableInodes,row.totalInodes) && "inodes"].filter(Boolean);
      if (pressure.length) alerts.push([host.id, "At least " + settings.percent + "% of " + pressure.join(" and ") + " unavailable on runner pool " + row.pool + ". Inspect filesystem capacity.", target]);
    }
    const dims = budgetMessage(host.budget, host.allocated, settings.percent);
    if (dims) alerts.push([host.id, `At least ${settings.percent}% of declared capacity reserved (${dims}).`, target]);
    if (settings.health && host.backend_binding_status !== "bound_observation") alerts.push([host.id, "Connection unverified. Inspect enrollment before enabling placement.", target]);
    else if (settings.health && !host.observation_fresh) alerts.push([host.id, "Observation stale or unavailable. Check the server connection.", target]);
    else if (settings.health && !host.last_observed_healthy) alerts.push([host.id, "Last observation reported unhealthy. Inspect server health.", target]);
    if (settings.held && completeRunnerStates(host) && host.runner_states.held > 0) alerts.push([host.id, `${host.runner_states.held} held. Inspect the original allocation before returning capacity.`, "outstanding"]);
  }
  for (const group of scaling?.groups ?? []) {
    const zero = resources.filter(([key]) => key !== "disk_mib" && group.limit?.[key] === 0).map(([,label]) => label);
    if (zero.length) alerts.push([group.name || group.id, "Zero shared budget for " + zero.join(", ") + ". Review group limits.", "scaling-limits"]);
    const dims = budgetMessage(group.limit, group.charged, settings.percent);
    if (dims) alerts.push([group.name || group.id, `At least ${settings.percent}% of the group budget in use (${dims}).`, "scaling-limits"]);
  }
  return <section className="card fleet-attention" aria-labelledby="fleet-attention">
    <h2 id="fleet-attention">Needs attention <small>{alerts.length}</small></h2>
    {hosts.length > 0 && <p>Server observations · {healthy} healthy · {unhealthy} unhealthy · {hosts.length - healthy - unhealthy} stale or unverified.
      {" "}Runner filesystem availability unknown or incomplete on {storageUnknown} of {hosts.length} servers.</p>}
    <div role="status">{alerts.length ? <ul>{alerts.map(([scope, reason, target], index) =>
      <li key={target + reason + index}><a href={`#${target}`}><strong>{scope}</strong> · {reason}</a></li>)}</ul> :
      <p>No warnings from the available observations at this threshold.</p>}</div>
    {scaling?.observed_at ? <p className="muted">Group usage observed {new Date(scaling.observed_at).toLocaleString()}.</p> :
      <p className="muted">{groupReaderAvailable ? <>Read the <a href="#scaling-limits">scaling summary</a> to include group usage.</> : "Group usage unavailable."}</p>}
    <details id="notification-settings"><summary>Notification settings</summary>
      <p>Warnings appear here while connected. Preferences are saved locally in this browser when available. No background notifications are sent.
        The threshold also applies to unavailable bytes and inodes on measured runner filesystems.</p>
      <label>Warn when a declared budget reaches
        <select value={settings.percent} onChange={e => setSettings({ ...settings, percent: Number(e.target.value) })}>
          {[70, 80, 90, 100].map(n => <option key={n} value={n}>{n}%</option>)}
        </select>
      </label>
      <label><input type="checkbox" checked={settings.health} onChange={e => setSettings({ ...settings, health: e.target.checked })} /> Warn about stale or unhealthy servers</label>
      <label><input type="checkbox" checked={settings.held} onChange={e => setSettings({ ...settings, held: e.target.checked })} /> Warn about held runners</label>
      <button className="quiet" type="button" onClick={() => setSettings(defaults)}>Reset warning settings</button>
    </details>
  </section>;
}

export function useWarningPreferences() {
  const [settings, set] = useState(preferences);
  function save(next) {
    set(next);
    try { if (next === defaults) window.localStorage.removeItem(preferenceKey); else window.localStorage.setItem(preferenceKey, JSON.stringify(next)); } catch { /* Session remains usable. */ }
  }
  return [settings, save];
}

export function FleetNavigation({fleet, observations=false, incidents, catalog, history, sizing, managesRepos }) {
  const [hash, setHash] = useState("overview");
  useEffect(() => {
    const update = () => setHash(window.location.hash.slice(1) || "overview");
    update();
    window.addEventListener("hashchange", update);
    return () => window.removeEventListener("hashchange", update);
  }, []);
  const links = [
    ["overview", "Overview"], ["servers", "Servers"], [managesRepos ? "garm-management" : catalog ? "catalog-start" : "pools", "Repositories"],
    ["broker-policy", "Scaling groups"], ["profiles", "Runner profiles"],
    ["jobs", "Jobs"], ["daily-jobs","Queue"], ["outstanding","Reconciliation"], ["timeline","Timeline"], ...(fleet?[["capabilities","Availability"],["playback","Fleet playback"],["host-forecasts","Host forecasts"],["database-health","Database health"],["readiness","Readiness centre"],["backups","Backup and recovery"],["workers","Background jobs"]]:[]), ["trust","Certificates"], ["reports","Reports"], ["lifecycle","Runner lifecycle"], ["analytics", "Analytics"], ...(observations?[["observation-review","Job archive"]]:[]),
    ["withdrawal","Maintenance"], [incidents?"incidents":"incident-history", "Incidents"], ["notification-settings", "Settings"],
    ["commissioning", "Commissioning"], ["continuity","Continuity"],
    ...(history ? [["ci-health", "CI Health"]] : []), ...(sizing ? [["ci-health-sizing", "Runner sizing"]] : []),
    ...(catalog ? [["github-repository-catalog", "Repository catalog"]] : []),
    ["hosts", "Hosts"], ["events", "Audit events"],
  ];
  return <nav aria-label="Fleet navigation">{links.map(([id, label]) =>
    <a className={hash === id ? "nav active" : "nav"} href={`#${id}`} key={id}
      aria-current={hash === id ? "location" : undefined}
      onClick={() => { const el = document.getElementById(id); if (el instanceof HTMLDetailsElement) el.open = true; }}>{label}</a>
  )}</nav>;
}

export function SetupGuide({ data }) {
  if (data.hosts.length && data.pools.length) return null;
  return <section className="card setup-guide"><h2>Set up your fleet</h2><ol>
    <li><a href="#servers">Inspect and enroll a server</a> · {data.hosts.length} configured</li>
    <li><a href={data.garm_management_available ? "#garm-management" : "#pools"}>Review repository pools</a> · {data.pools.length} configured</li>
    <li><a href="#profiles">Choose runner sizes</a> and <a href="#broker-policy">set shared group limits</a>.</li>
  </ol></section>;
}

const waitReason = {
  lane_occupied: "This allocation lane is occupied. Check its current job and retirement status.",
  dir_cpu_boundary_unverified: "The commissioned DIR CPU boundary is unverified. Ask the host owner to check signed quota readback.",
  host_heavy_limit: "The server has reached its heavy runner limit across all groups. Check retained runners and other approved servers before changing the ceiling.",
  host_resource_policy: "New work is paused by the server resource policy. Inspect signed CPU history, remaining allowance and free space, or review another approved route.",
  profile_disk_below_backing: "The runner profile reserves less disk than the storage requires. Review the profile disk size.",
  host_eligibility: "The selected server is ineligible for this pool. Review its enrollment and runner profile mapping.",
  placement_budget: "The runner did not fit the current placement limits. Review host mode, health, reserved headroom and available capacity.",
  group_budget: "The shared group could not fit this runner. Inspect group usage and held allocations.",
  repository_or_pool_limit: "The repository or pool could not accept another runner of this size. Review the configured runner limits.",
};

export function describeWait(reason, subject = "The job") {
  if (Object.hasOwn(waitReason, reason)) return waitReason[reason];
  const match = /^(global|host|pool|group|repository|profile)_(cpu|ram|disk|runners)$/.exec(reason);
  if (!match) return "Review the placement decision.";
  const scope = { global: "fleet", host: "server", pool: "pool", group: "shared group", repository: "repository", profile: "size profile" }[match[1]];
  const resource = { cpu: "CPU", ram: "RAM", disk: "disk", runners: "runner count" }[match[2]];
  return `${subject} would exceed the ${scope} ${resource} limit. Review reservations and held runners against this limit.`;
}

const preparationReason = {
  unknown: "The original no longer matches its commissioning evidence. Capacity remains charged.",
  uncommissioned: "Only independently commissioned pools with approved preparation keys can prepare a slot.",
  target_zero: "The target is zero. Any charged original still requires verified withdrawal.",
  disabled: "This server is disabled.",
  draining: "This server is draining.",
  evidence_unavailable: "Health, inventory or accounting evidence is unavailable. Preparation is blocked.",
  profile_mismatch: "The commissioned route or size no longer matches the original.",
  awaiting_preparation: "Waiting for preparation. Approved queued work takes priority.",
  preparing: "Preparation is unconfirmed. Capacity remains charged.",
  withdrawing: "Withdrawal is unconfirmed. Capacity remains charged.",
  prepared: "Preparation confirmed. Registration still requires an approved queued job.",
};

function PreparationSummary({rows}) {
  if (!Array.isArray(rows) || !rows.length) return null;
  return <section aria-label="Unregistered prepared capacity">
    <h3>Unregistered prepared capacity</h3>
    <p>These slots are included in reserved capacity. They cannot accept jobs. The effective target reflects recorded policy, health and limits. Each new preparation requires a fresh admission decision.</p>
    <ul>{rows.map(row => <li key={row.pool}>
      <strong>{row.host || "Workflow-bound pool"} · {row.pool}</strong>
      {row.profile && <p>{row.profile} · {originalSize(row.size)}</p>}
      <p>Prepared minimum · desired {row.desired} · effective {row.effective} · confirmed {row.confirmed} · held {row.held}</p>
      <p>Registered idle · desired {row.desired_registered_idle} · effective {row.effective_registered_idle}. Registration requires a job.</p>
      <p>{Object.hasOwn(preparationReason,row.reason) ? preparationReason[row.reason] : describeWait(row.reason,"Preparation")}</p>
      {row.held > 0 && row.reason !== row.state && <p>{preparationReason[row.state]}</p>}
    </li>)}</ul>
  </section>;
}

const laneProgress = {
  reserved: ["Capacity reserved", "The provisioner operator should match the original journal to the writer reservation and check attachment before any retry."],
  grant: ["Grant linked", "The allocator operator should check the exact grant and stock CREATE receipt. No launch is confirmed by this grant."],
  create: ["Stock request charged", "The provider operator should read back the original CREATE and START operations. A missing reply cannot establish failure."],
  started: ["Runner start recorded", "The workflow observer should match the runner to this job attempt. Assignment remains unconfirmed."],
  assigned: ["Assignment observed", "The workflow observer should obtain the terminal event for this runner and attempt."],
  completed: ["Completion observed", "The host custodian should verify original deletion and storage retirement, then check the writer release receipt."],
  conflict: ["Conflicting original evidence", "The writer operator should reconcile the original assignment, host and stock records before any further action."],
};

function LaneProgress({lane}) {
  const released = lane.state === "released";
  const matched = matchedRelease(lane);
  const stage = lane.observed_stage;
  const [label, action] = Object.hasOwn(laneProgress, stage) ? laneProgress[stage] :
    ["Stage unavailable", "The writer operator should inspect the original request and reconcile the current charge."];
  return <>
    <p><strong>{label}</strong>{lane.runner_id && <> · Runner {lane.runner_id}</>}</p>
    <p>Repository {lane.repository_id} · epoch {lane.lane_epoch || "unverified"} · writer state {lane.state}</p>
    {lane.run_id && <p>Run {lane.run_id} · attempt {lane.attempt}{stage === "completed" && lane.cancelled && " · cancellation observed"}</p>}
    {lane.reservation_operation ? <p>Reservation operation <code>{lane.reservation_operation}</code></p> :
      <p>Reservation operation unavailable. The writer operator should check the original audit entry before any retry.</p>}
    {lane.allocation_sha256 && <p>Allocation <code>{lane.allocation_sha256}</code></p>}
    {lane.stock_request_key && <p>Stock request <code>{lane.stock_request_key}</code></p>}
    {lane.original_sha256 && <p>Original runner <code>{lane.original_sha256}</code></p>}
    {released ? <p>{matched
      ? "The writer recorded a matching retirement receipt. The provisioner operator should confirm the journal seal and refresh the eligible queue. Retirement alone cannot confirm job completion."
      : stage === "conflict" ? "Release unresolved in this view. " + action
      : "Release unresolved in this view. The writer operator should reconcile the original and retained receipt before inferring usable capacity."}</p>
      : <p>{action} Queue withdrawal or cancellation alone cannot release the original. Keep its charge until verified retirement.</p>}
  </>;
}

function originalSize(size) {
  if (![size?.cpu_millis, size?.ram_mib, size?.disk_mib].every(n => Number.isSafeInteger(n) && n > 0)) return "Original size unavailable";
  return `${size.cpu_millis / 1000} CPU · ${size.ram_mib} MiB RAM · ${size.disk_mib} MiB disk`;
}

export function FleetSummary({ data, historyAvailable, activity }) {
  const summary = data.fleet_summary;
  const sections = [
    ["Servers", data.hosts.length, "#servers"],
    ["Repository pools", data.pools.length, "#pools"],
    ["Repositories in policy", summary?.policy_repositories, "#broker-policy"],
    ["Scaling groups", summary?.scaling_groups, "#broker-policy"],
  ];
  const counts = ["active", "idle", "provisioning", "retiring", "held", "reserved", "other"];
  const covered = data.hosts.length > 0 && data.hosts.every(completeRunnerStates);
  return <section id="fleet-inventory" className="card fleet-summary" aria-label="Fleet inventory">
    <dl>{sections.map(([label,value,href]) => <div key={label}><dt><a href={href} aria-label={`Inspect ${label.toLowerCase()}`}>{label}</a></dt>
      <dd>{Number.isSafeInteger(value) && value >= 0 ? value : "Unavailable"}</dd></div>)}</dl>
    {historyAvailable && (activity
      ? <p>GitHub jobs observed · {activity.queued} queued · {activity.running} running. Selected workflows at <time dateTime={activity.observed_at}>{new Date(activity.observed_at).toLocaleString()}</time>. <a href="#ci-health">View included workflows</a></p>
      : <p><a href="#ci-health">Read workflow activity</a> to see observed queued and running jobs.</p>)}
    {!historyAvailable && <p className="muted">Queued and running GitHub job counts are unavailable.</p>}
    {!covered && <p className="muted">Fleet runner-state counts are unavailable. Check individual servers for recorded slots.</p>}
    {covered && <p>Runner slots · {counts.map(k => [k, data.hosts.reduce((sum,h) => sum+h.runner_states[k],0)])
      .filter(([k,n]) => k !== "other" || n > 0).map(([k,n]) => `${n} ${k}`).join(" · ")}</p>}
    <PreparationSummary rows={summary?.dir_preparations}/>
    {summary?.recent_waits?.length > 0 && <section aria-label="Recent placement refusals">
      <h3>Waiting for placement</h3>
      <p className="muted">These were the writer's decisions at the times shown. A job may have since been cancelled upstream.</p>
      {summary.recent_waits.map(w => <article key={w.request_key}>
        <strong>Job {w.job_id} · {w.host}</strong>
        <p>{describeWait(w.reason)}</p>
        <a href={`#wait-${w.operation_id}`} onClick={()=>{const row=document.getElementById(`wait-${w.operation_id}`);if (row instanceof HTMLDetailsElement) row.open = true;}}>View original decision for job {w.job_id}</a>
        <details id={`wait-${w.operation_id}`}><summary>Decision at <time dateTime={w.observed_at}>{new Date(w.observed_at).toLocaleString()}</time></summary>
          <p>Repository {w.repository_id} · workflow {w.workflow_id} · pool {w.pool}</p>
          <p>Operation <code>{w.operation_id}</code> · request <code>{w.request_key}</code></p>
        </details>
      </article>)}
    </section>}
    {summary?.live_lane_sizes?.length > 0 && <section aria-label="Live allocations by original size">
      <h3>Live allocations by original size</h3>
      <p className="muted">These are capacity charges. Allocated runners stay charged through verified retirement, including holds.</p>
      <ul>{summary.live_lane_sizes.map(({host, size, reserved, consumed}) =>
        <li key={host + JSON.stringify(size)}><strong>{host}</strong> · {originalSize(size)} · {reserved} reserved · {consumed} charged to grants or runners</li>)}</ul>
    </section>}
    {Array.isArray(summary?.recent_lanes) && <details><summary>Recent allocation receipts</summary>
      <p>Latest 20 reservations in this snapshot. Earlier requests can still hold capacity. Compare live totals and the original journal after reconnecting.</p>
      {summary.recent_lanes.length === 0 ? <p>No receipts in this snapshot. Unattended operation is unverified.</p> : <ul>
        {summary.recent_lanes.map(lane => <li key={lane.request_key}><strong>Job {lane.job_id} · {lane.host}</strong>
          <LaneProgress lane={lane}/>
          <p>{originalSize(lane.size)}</p>
          <p>Requested pool {lane.pool} · Workflow {lane.workflow_id}</p>
          <p>Original request <code>{lane.request_key}</code></p>
          {lane.release && <details id={`release-${lane.release.release_id}`}><summary>View retirement receipt</summary>
            <p>Recorded release time <time dateTime={lane.release.released_at}>{new Date(lane.release.released_at).toLocaleString()}</time>.</p>
            <dl>{[["Stock request",lane.release.stock_request_key],["Original runner",lane.release.original_sha256],
              ["Allocation",lane.release.allocation_sha256],["Release",lane.release.release_id],["Receipt SHA-256",lane.release.receipt_sha256],
              ["Custodian checkpoint",lane.release.checkpoint_sha256]].map(([label,value]) =>
              <div key={label}><dt>{label}</dt><dd><code>{value}</code></dd></div>)}</dl>
          </details>}</li>)}</ul>}
    </details>}
  </section>;
}

import {laneVersion, matchedRelease} from "./lane-evidence.js";
import { digest } from "./operator-preferences.js";
const fields = [
  "Reservation",
  "Assignment",
  "Release",
  "Server",
  "Pool",
  "Repository",
  "Group",
  "Incident",
  "Workflow",
  "Policy",
  "Change",
];
export const upgrade = {
  "UI only":
    "Verify navigation, versioned assets and role visibility. Retain physical results.",
  Reporting:
    "Check clock bounds, original event identity, source coverage and history compatibility.",
  Storage:
    "Verify snapshot restore, schema compatibility, backing identity and retirement proof for the affected backend.",
  Controller:
    "Reconcile queued demand, persisted operations, retry behavior and policy mappings.",
  Writer:
    "Verify the single active writer, original reservations, durable receipts and fencing before any transfer.",
  Provisioning:
    "Check host custody, original staging, registration and cleanup on the affected route.",
  Environment:
    "Review changed binaries, service isolation, host identity, dependencies and storage independently.",
};
// Scope hashes are correlation aids for a private operator. They are not
// anonymous, signed, or a replacement for a consistent SQLite snapshot.
export const incidentKey = r => [r.id, r.opened, r.scope, r.rule];
export const jobKey = j => [j.source, j.repo, j.workflow, j.job, j.run, j.attempt];
export const fresh = (at, limit=180000) => {
  const age = Date.now()-Date.parse(at);
  return age>=0 && age<limit;
};
export function monitorCurrent(m) {
  return m && !m.unavailable && fresh(m.checked,2000*(m.interval_seconds||60));
}
export async function snapshot(data, summary, activity, alias, tasks = [], selected) {
  const names = new Map();
  if (selected) selected = new Set(selected);
  if (!alias.trim()) throw Error();
  const rows = [],
    missing = [];
  const site = await digest(["fleet-history-983", alias.trim()]);
  if (!fresh(data.observed_at)) missing.push(...fields);
  if (!monitorCurrent(data.incidents)) missing.push("Incident");
  if (!fresh(activity?.observed_at)) missing.push("Workflow");
  if (!fresh(summary?.observed_at)) missing.push("Repository","Group");
  function record(category, key, values, state = "review", label, selectable = false) {
    if (selectable && selected && !selected.delete(JSON.stringify(key))) return;
    if (key == null || values == null) {
      missing.push(category);
      return;
    }
    rows.push(
      Promise.all([digest([site, category, key]), digest(values)]).then(
        ([id, version]) => {
          if (label) names.set(id,label);
          return { category, id, version, state };
        },
      ),
    );
  }
  const list = (name, arr, read) => {
    if (!Array.isArray(arr)) missing.push(name);
    else arr.forEach(read);
  };
  record("Policy", "current", data.policy_revision);
  if (!Array.isArray(data.fleet_summary?.recent_lanes)) missing.push("Assignment", "Release");
  list("Reservation", data.fleet_summary?.recent_lanes, (l) => {
    const matched = matchedRelease(l);
    const stage = l.observed_stage || "unavailable";
    const label = "Job " + l.job_id + " · " + l.host + " · " + stage +
      (l.attempt ? " · run " + l.run_id + " attempt " + l.attempt : "") +
      (stage === "completed" && l.cancelled ? " · cancellation observed" : "") +
      (l.state === "released" ? matched ? " · receipt matched" : " · release unresolved" : " · " + l.state);
    record("Reservation", l.request_key, laneVersion(l), matched ? "receipt" : "held", label);
    if (l.job_id)
      record("Assignment", l.request_key, [
        l.repository_id, l.job_id, l.workflow_id, l.original_sha256, l.runner_id,
        l.run_id, l.attempt, l.cancelled, stage, l.host, l.pool, l.state,
      ], "review", label);
    if (l.release || l.state === "released")
      record("Release", l.request_key, [l.release, matched], matched ? "receipt" : "held", label);
  });
  list("Server", data.hosts, (h) =>
    record("Server", h.id, [
      h.mode,
      h.backend_binding_status,
      h.budget,
      h.allocated,
      h.runner_states,
      h.last_observed_healthy,
      h.observation_fresh,
    ]),
  );
  list("Pool", data.pools, (p) =>
    record("Pool", p.id, [p.hosts, p.budget, p.allocated]),
  );
  const same =
    summary &&
    summary.policy_revision === data.policy_revision &&
    data.policy_revision;
  list("Repository", same ? summary.repositories : null, (r) =>
    record("Repository", r.repository_id, [
      r.controller_max_runners,
      r.controller_weight,
      r.placement_hold,
      r.pools?.map((p) => [
        p.pool_id,
        p.size_profile,
        p.size_profile_sequence,
        p.controller_max_runners,
      ]),
    ]),
  );
  list("Group", same ? summary.groups : null, (g) =>
    record("Group", g.id, [g.hosts, g.pools, g.limit, g.charged]),
  );
  list("Incident", data.incidents?.rows, (r) =>
    record(
      "Incident",
      incidentKey(r),
      [r.version, r.ack, r.severity, r.recovered, r.muted, r.unknown],
      r.recovered && Date.parse(r.recovered)<=Date.parse(data.incidents.checked) && !r.unknown && monitorCurrent(data.incidents)
        ? "recovered"
        : "review",
      "#"+r.id+" · "+r.scope+" · "+r.rule, true,
    ),
  );
  list("Workflow", activity?.rows, (j) =>
    record(
      "Workflow",
      jobKey(j),
      j.state, "review", "Job "+j.job+" · attempt "+j.attempt+" · "+j.state, true,
    ),
  );
  list("Change", data.events, (c) =>
    record("Change", c.sequence, [c.kind, c.at]),
  );
  const report = {
    format: 2,
    at: data.observed_at,
    site,
    rows: await Promise.all(rows),
    missing: [...new Set(missing)],
    tasks,
  };
  if (selected?.size) throw Error();
  Object.defineProperty(report,"names",{value:names});
  validateReport(report);
  return report;
}
export const checks = [
  "Maintenance scheduled",
  "Pending policy draft",
  "Recovery copy obtained",
  "Consistency verified separately",
  "Writer fencing unresolved",
  "Reconcile outstanding charges",
  "Owner decision required",
];
export function validateReport(v) {
  const hash = (x) => typeof x === "string" && /^[a-f0-9]{64}$/.test(x);
  if (
    v?.format !== 2 ||
    !hash(v.site) ||
    typeof v.at !== "string" ||
    !Number.isFinite(Date.parse(v.at)) ||
    !Array.isArray(v.rows) ||
    v.rows.length > 5000 ||
    v.rows.some(
      (r) =>
        !fields.includes(r?.category) ||
        !hash(r.id) ||
        !hash(r.version) ||
        !["receipt", "held", "review", "recovered"].includes(r.state),
    ) ||
    new Set(v.rows.map((r) => r.id)).size !== v.rows.length ||
    !Array.isArray(v.missing) ||
    !v.missing.every((k) => fields.includes(k)) ||
    !Array.isArray(v.tasks) ||
    !v.tasks.every((k) => checks.includes(k))
  )
    throw Error();
  return v;
}
export function difference(old, current) {
  validateReport(old);
  validateReport(current);
  if (old.site !== current.site || Date.parse(old.at) > Date.parse(current.at))
    throw Error();
  const left = new Map(old.rows.map((r) => [r.id, r])),
    right = new Map(current.rows.map((r) => [r.id, r]));
  return [...new Set([...left.keys(), ...right.keys()])].map((id) => {
    const a = left.get(id),
      b = right.get(id),
      category = (a || b).category;
    let state = !b
      ? "Missing · unresolved"
      : !a
        ? "New or outside earlier window"
        : a.version === b.version
          ? "Matching evidence"
          : "Changed · inspect original";
    if (a && b && category === "Incident" && b.state === "recovered")
      state = "Recovery reported";
    if (a && b && a.state === "receipt" && b.state === "held")
      state = "Contradiction · retain charge";
    if (b?.state === "held" && a?.state !== "receipt")
      state = (a && a.version !== b.version ? "Changed · " : !a ? "New to window · " : "") + "Unresolved · retain charge";
    if (current.missing.includes(category) || old.missing.includes(category))
      state = "Unverified · incomplete feed";
    return { category, id, state, label:current.names?.get(id) };
  });
}
export function digestGroups(rows, minutes) {
  const groups = new Map();
  for (const r of rows
    .filter((r) => !r.recovered)
    .slice()
    .sort((a, b) => Date.parse(a.opened) - Date.parse(b.opened))) {
    const key = JSON.stringify([r.scope, r.group_id ?? null]);
    const groupsForScope = groups.get(key) || [];
    const last = groupsForScope.at(-1);
    if (
      last &&
      Date.parse(r.opened) - Date.parse(last[0].opened) <= minutes * 60000
    )
      last.push(r);
    else groupsForScope.push([r]);
    groups.set(key, groupsForScope);
  }
  return [...groups.values()]
    .flat()
    .sort(
      (a, b) =>
        Number(b.some((x) => x.severity === "critical")) -
        Number(a.some((x) => x.severity === "critical")),
    );
}

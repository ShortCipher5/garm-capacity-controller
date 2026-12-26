import {scopeStatus} from "./fleet-scopes.js";

// Independent checks use only the snapshot they came from. Names stay in
// the private table. Only fixed guidance, timestamps and local aliases are exported.
export function checks(data, hosts, summary, scopes, interrupted = false) {
  const rows = [];
  function row(scope, identity, state, owner, next, at, reason) {
    const key = JSON.stringify([scope, ...identity]);
    const stamp = typeof at === "string" && Number.isFinite(Date.parse(at)) && !at.startsWith("0001-")
      ? new Date(at).toISOString() : null;
    rows.push({key, scope, identity: identity.join(" / "), state, owner, next, at: stamp, reason});
  }
  const site = data.admission_ready && !data.guarded_inventory_hold;
  row("Site", [], interrupted ? "unconfirmed" : site ? "observed" : "blocked",
    "Writer operator", "Refresh the complete inventory behind a new writer barrier", data.observed_at,
    interrupted ? "Overview refresh interrupted" : data.guarded_inventory_hold ? "Inventory held" :
      site ? "Admission readiness reported" : "Admission unavailable");
  row("Release", [], "external", "Site reviewer", "Match the installed build digest, release and site", null,
    "No independent release receipt in this view");
  row("Image", [], "external", "Host operator", "Verify the signed image, provenance and boot", null,
    "Requires independent image evidence");
  if (!hosts.length) row("Server", [], "dependent", "Host operator", "Inspect a commissioned target",
    null, "No host observations");
  for (const h of hosts) {
    const failures = [
      h.backend_binding_status !== "bound_observation" && "Backend unverified",
      !h.observation_fresh && "Stale or missing inventory",
      !h.last_observed_healthy && "Health unconfirmed",
      h.new_claims_paused && "New claims paused",
    ].filter(Boolean);
    row("Server", [h.id], interrupted ? "unconfirmed" : failures.length ? "blocked" : "observed",
      "Host operator", failures.length ? "Review binding, connection, health and pause" : "Verify reserves and independent custody",
      h.observed_at, failures.join(" · ") || "Fresh healthy observation");
    if (Number.isSafeInteger(h.runner_states?.held)) {
      const held = h.runner_states.held > 0;
      row("Retained capacity", [h.id], interrupted ? "unconfirmed" : held ? "blocked" : "observed",
        "Writer operator", "Reconcile each original before reuse", data.observed_at,
        held ? "Held runners recorded" : "No held runners in the snapshot");
    }
  }
  const revisionMismatch = summary && data.policy_revision && summary.policy_revision !== data.policy_revision;
  if (revisionMismatch || interrupted) summary = null;
  const mismatch = revisionMismatch || (scopes && (
    (data.fleet_policy_generation && scopes.generation !== data.fleet_policy_generation) ||
    (summary && scopes.revision !== summary.broker_policy_revision)));
  if (interrupted || mismatch || scopes) {
    row("Writer revision", [], interrupted ? "unconfirmed" : mismatch ? "blocked" : "review", "Writer operator",
      "Refresh overview, capacity and commissioned pools together", data.observed_at,
      interrupted ? "Current writer observation unavailable" : mismatch ? "Snapshots refer to different policies or generations" :
        summary ? "Current read revisions agree" : "Capacity revision unavailable");
    if (interrupted || mismatch) scopes = null;
  }
  const policy = new Map((summary?.repositories || []).flatMap(r => (r.pools || []).map(p => [p.pool_id, p])));
  if (!data.pools.length) row("Pool", [], "dependent", "GARM operator",
    "Read back disabled pool enrollment", null, "No pool mapping available");
  for (const pool of data.pools) {
    const p = policy.get(pool.id);
    const issues = p && [
      p.placement_hold && "Placement held", !p.size_profile && "Missing size profile",
      p.over_limit_new_placements_stopped && "Controller limit exceeded",
      p.upstream_state === "ownership_conflict" && "Stock ownership conflict",
      p.upstream_garm?.enabled === false && "Stock pool disabled",
    ].filter(Boolean);
    const missing = !p || p.upstream_state !== "observed" || p.upstream_garm?.enabled !== true || summary.upstream_garm_available !== true;
    row("Pool", [pool.id], issues?.length ? "blocked" : missing ? "dependent" : "observed",
      "GARM operator", "Read current mappings and confirm stock settings",
      p ? summary.upstream_observed_at || summary.observed_at : null,
      issues?.join(" · ") || (!summary ? "Capacity read required" : !p ? "No matching policy" :
        missing ? "Stock readback unavailable" : "Mapped pool and stock settings observed"));
  }
  for (const r of summary?.repositories || []) {
    const review = r.charge_attribution === "incomplete" || !r.pools?.length || !r.controller_max_runners;
    row("Repository", [r.repository_id], r.placement_hold || r.over_limit_new_placements_stopped ? "blocked" :
      review ? "review" : "observed", "Repository owner", "Verify registration, workflow scope and cap",
      summary.observed_at, review ? "Membership, attribution or cap needs review" : "Check repository placement policy");
  }
  for (const g of summary?.groups || []) row("Group", [g.id],
    g.placement_hold || g.over_limit_new_placements_stopped ? "blocked" : "review",
    "Policy operator", "Check parent limits, size caps and host membership",
    summary.observed_at, "Shared group policy recorded");
  const routes = scopes?.scopes || [];
  if (!routes.length) row("Workflow", [], "dependent", "Repository owner",
    "Read commissioned scopes and confirm the workflow allowlist", null,
    scopes ? "No commissioned routes" : "A matching writer revision is required");
  for (const s of routes) {
    const identity = [s.host, s.pool_id, s.repository_id, s.group_id];
    const enabled = ["placements_enabled","first_birth_enabled"].includes(s.status);
    row("Route", identity, enabled ? "observed" : "blocked", "Writer operator",
      "Check commissioned placement and rollout policy", scopes.observed_at,
      Object.hasOwn(scopeStatus,s.status) ? scopeStatus[s.status] : "Unknown scope status");
    row("Workflow", identity, enabled ? "external" : "dependent", "Repository owner",
      "Confirm exact workflow ID and independent execution authority", null,
      enabled ? "Scope alone cannot verify workflow approval" : "Waiting for route eligibility");
  }
  const lanes = data.fleet_summary?.recent_lanes;
  row("First allocation", [], interrupted || !Array.isArray(lanes) ? "dependent" : lanes.length ? "review" : "unobserved",
    "Site reviewer", "Match the first reservation, runner and release to the approved build under #948",
    !interrupted && Array.isArray(lanes) ? data.observed_at : null,
    interrupted || !Array.isArray(lanes) ? "Writer history unavailable" :
      lanes.length ? "Recent history alone cannot prove first launch" : "No first-run receipt in the current window");
  return rows;
}

export function changes(previous, current) {
  const before = new Map(previous.map(r => [r.key, r]));
  const seen = new Set(current.map(r => r.key));
  return [...current.map(r => {
    const old = before.get(r.key);
    const change = !old ? "new" : old.state === r.state ?
      old.reason === r.reason ? "unchanged" : "reason changed" :
      r.state === "observed" ? "observed after " + old.state : "was " + old.state;
    return {...r, change, at: r.at || old?.at || null};
  }), ...previous.filter(p => !seen.has(p.key) && (p.identity || !current.some(r => r.scope === p.scope))).map(p => ({
    ...p, state: "unconfirmed", change: "Absent from latest read. Verify separately.",
    reason: p.state === "unconfirmed" ? p.reason : "Previously " + p.state + " · " + p.reason,
  }))];
}

export function redactedReadiness(report, aliases) {
  return report.map(({key, scope, state, owner, at, next, reason, change}) => {
    if (!aliases.has(key)) aliases.set(key, "R" + (aliases.size + 1));
    return {reference: aliases.get(key), scope, state, owner, at, next, reason, change};
  });
}

// Only non-authorizing measurements and version information are kept in an
// encrypted plan. Reinspection must obtain a new enrollment review.
export function discoveryBaseline(result) {
  if (!result) return null;
  const cap = result.connected_enrollment_capability;
  return {
    target: result.profile_id,
    connection: result.connection_revision ?? null,
    version: result.identity?.server_version ?? null,
    binding: result.identity?.stored_binding_class ?? null,
    backend: cap?.storage_driver ?? null,
    pool: cap?.storage_pool ?? result.totals?.storage_pool ?? null,
    cpu: cap?.cpu_millis_total ?? result.totals?.cpu_millis ?? null,
    memory: cap?.ram_mib_total ?? result.totals?.ram_mib ?? null,
    storage: cap?.pool_mib_total ?? result.totals?.storage_pool_disk_mib ?? null,
  };
}
export function discoveryChanges(before, result) {
  const now = discoveryBaseline(result);
  if (!before || !now || before.target !== now.target) return null;
  return Object.keys(now).filter(k => now[k] !== before[k]).map(k =>
    k+" · "+(before[k] ?? "unknown")+" → "+(now[k] ?? "unknown"));
}

export function compareInventory(copy, current) {
  if (!copy || !current) return null;
  const old = new Set(copy);
  const latest = new Set(current);
  return {
    onlyCurrent: current.filter(key => !old.has(key)),
    onlyCopy: copy.filter(key => !latest.has(key)),
  };
}

export function rolloutStatus(board, row) {
  const scope = board.filter(o => o["Site alias"] === row["Site alias"] && o.backend === row.backend && o.mode === row.mode && o.Host === row.Host);
  if (scope.some(o => o.date > row.date)) return "Historical";
  const changed = o => o.Release !== row.Release || o.Topology !== row.Topology ||
    Object.keys({...o.versions,...row.versions}).some(k => o.versions?.[k] !== row.versions?.[k]);
  if (scope.some(o => o.date === row.date && (changed(o) ||
    Object.keys(row.results || {}).some(k => row.results[k].state !== o.results?.[k]?.state))))
    return "Conflicting candidates on this date. Review versions, results and topology.";
  if (scope.some(o => o.date < row.date && changed(o)))
    return "Changed release, version or topology. Recheck compatibility.";
  return "Review required";
}

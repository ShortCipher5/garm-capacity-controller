import {matchedRelease} from "./lane-evidence.js";
const originalFields = ["request_key", "job_id", "workflow_id", "repository_id", "lane_epoch",
  "reservation_operation", "allocation_sha256", "stock_request_key", "original_sha256", "run_id", "attempt", "runner_id"];

// Only the writer's matched terminal receipt can resolve a saved original.
// The last 20 requests are a window, not a full inventory.
export function originalsFor(route, lanes) {
  if (!Array.isArray(lanes)) return null;
  return lanes
    .filter((l) => l.host === route.host && l.pool === route.pool)
    .map(l => Object.fromEntries(originalFields.filter(key => l[key] != null).map(key => [key,l[key]])));
}

export function compareOriginals(route, lanes) {
  const current = originalsFor(route, lanes);
  const prior = route.originals || [];
  const rows = [
    ...prior,
    ...(current || []).filter(
      (c) => !prior.some((p) => p.request_key === c.request_key),
    ),
  ];
  return rows.map((row) => {
    const matches = (lanes || []).filter(
      (l) => l.request_key === row.request_key,
    );
    const lane = matches.length === 1 && matches[0];
    const same =
      lane &&
      lane.host === route.host &&
      lane.pool === route.pool &&
      lane.job_id === row.job_id &&
      lane.workflow_id === row.workflow_id &&
      originalFields.every(key => row[key] == null || row[key] === lane[key]);
    const resolved = same && matchedRelease(lane);
    return {
      ...row,
      state: same && (lane.state !== "released" || resolved) ? lane.state : "unresolved",
      release: resolved ? lane.release.release_id : null,
      added: !prior.includes(row),
    };
  });
}

export function withdrawalReview(kind, id, revision, view) {
  const repo = kind === "repository";
  const observed = repo ? view?.repository_id : view?.host_id;
  if (
    !id ||
    observed !== id ||
    revision == null ||
    revision !== view?.policy_revision
  )
    throw Error(
      "Identity or policy changed. Read the overview and saved limits again.",
    );
  const counts = [
    ["Active reservations", view.active_reservations],
    ["Unknown or failed", view.unknown_reservations],
    ["Inventory items", view.inventory_count],
    ["Unused grants", view.unused_grants],
    ...(repo
      ? [
          [
            "Preparations",
            view.preparations === undefined ? 0 : view.preparations,
          ],
        ]
      : [["Native bindings", view.native_domain_bindings]]),
  ];
  const blockers = repo ? view.unlink_blockers : view.decommission_blockers;
  if (
    !Array.isArray(blockers) ||
    blockers.some((v) => typeof v !== "string") ||
    counts.some(([, n]) => !Number.isSafeInteger(n) || Number(n) < 0)
  )
    throw Error("Incomplete lifecycle evidence. Keep this withdrawal open.");
  const outstanding = blockers.length > 0 || counts.some(([, n]) => n !== 0);
  let stage;
  if (repo && view.in_broker_policy === false) {
    // A detached repository no longer has a pool set for the summary query.
    // Its default zero counters cannot establish physical absence.
    counts.length = 0;
    stage =
      view.unlink_recorded === true
        ? "Controller unlink recorded"
        : "Controller unlink unconfirmed";
  } else if (outstanding) stage = "Outstanding obligations";
  else if (!repo)
    stage =
      view.decommission_ready === true
        ? "Review controller decommission"
        : "Check decommission prerequisites";
  else if (view.in_broker_policy === true)
    stage =
      view.unlink_ready === true
        ? "Review controller unlink"
        : view.claims_paused
          ? "Check drain prerequisites"
          : "Pause and review existing registrations";
  else stage = "Controller link unknown";
  const handoff = view.stock_handoff;
  const removed =
    repo &&
    handoff?.status === "verified_native_removal" &&
    Number.isFinite(Date.parse(handoff.observed_at));
  const native = !repo
    ? "Check native resources separately"
    : view.upstream_garm_found
      ? "GARM registration present"
      : removed
        ? "Native removal last verified " + handoff.observed_at
        : "Native removal unconfirmed";
  return { stage, counts, blockers, native };
}

export function retainRoutes(prior, routes, lanes) {
  const key = (route) =>
    JSON.stringify([route.repository, route.pool, route.host]);
  const retained = new Map(prior.map((r) => [key(r), r]));
  for (const route of routes) {
    const old = retained.get(key(route));
    const current = originalsFor(route, lanes);
    const known = old?.originals || [];
    // Re-saving an interrupted withdrawal must not erase unresolved originals
    // that have since fallen outside the bounded window.
    const originals = known.length
      ? [
          ...known.map(saved => {
            // Add newly observed identities without replacing any earlier
            // evidence, including when the current request is ambiguous.
            const matches = (current || []).filter(r => r.request_key === saved.request_key);
            if (matches.length !== 1 || !originalFields.every(key =>
              saved[key] == null || saved[key] === matches[0][key])) return saved;
            return { ...matches[0], ...saved };
          }),
          ...(current || []).filter(
            (r) => !known.some((o) => o.request_key === r.request_key),
          ),
        ]
      : current;
    retained.set(key(route), { ...route, originals });
  }
  return [...retained.values()];
}

// The arithmetic fit is an upper bound. A host-wide registration, or even
// a group membership, is insufficient proof of an independent runner route.
export function drainImpact(route, options, excluded, removed, scopes, scaling, summary) {
  const matches = o => o.id===route.id && o.p.pool_id===route.p.pool_id;
  const evidence = [...(summary?.recent_waits||[]), ...(summary?.recent_lanes||[])]
    .filter(w=>w.pool===route.p.pool_id&&w.host===route.id);
  const workflows = [...new Set(evidence.map(w=>w.workflow_id).filter(Boolean))];
  const current = scopes && scopes.revision===scaling?.broker_policy_revision ? scopes.scopes : [];
  const survivors = options.filter(o=>!matches(o)&&o.repo.repository_id===route.repo.repository_id&&
    o.repo.repository_id!==removed && !excluded.includes(o.id) && o.fit>0 && route.p.size_profile &&
    o.p.size_profile===route.p.size_profile && current.some(s=>s.repository_id===o.repo.repository_id &&
      s.pool_id===o.p.pool_id && s.host===o.id && s.size_profile===route.p.size_profile &&
      s.status==="placements_enabled" && s.max_runners>0 && o.groups.some(g=>g.id===s.group_id)));
  return {workflows, lost:route.fit, remaining:survivors.map(o=>({host:o.id,pool:o.p.pool_id,slots:o.fit}))};
}

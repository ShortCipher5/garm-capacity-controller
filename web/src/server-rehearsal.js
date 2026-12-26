import { dimensions } from "./operations.js";
const labels = ["CPU", "memory", "runner disk", "slots"];
const integer = (n) => Number.isSafeInteger(n) && n >= 0;
const valid = (v) => dimensions.every((k) => integer(v?.[k])) && v.disk_mib > 0;
export function remaining(host) {
  if (
    !valid(host?.budget) ||
    !dimensions.every((k) => integer(host?.allocated?.[k]))
  )
    return null;
  return Object.fromEntries(
    dimensions.map((k) => [k, Math.max(0, host.budget[k] - host.allocated[k])]),
  );
}
export function profileBottleneck(budget, profile) {
  if (
    !dimensions.every(
      (k) =>
        budget?.[k] !== "" &&
        budget?.[k] != null &&
        integer(Number(budget[k])) &&
        integer(profile?.[k]) &&
        profile[k] > 0,
    )
  )
    return null;
  const slots = dimensions.map((k) =>
    Math.floor(Number(budget[k]) / profile[k]),
  );
  const count = Math.min(...slots);
  return { count, axes: labels.filter((_, i) => slots[i] === count) };
}
// One proposed runner per selected pool. Greedy in the displayed order.
// No current charge, registration or approval moves with a name.
export function replacementPlan(
  data,
  scaling,
  source,
  destination,
  chosen,
  failed,
  addition = false,
) {
  const original = addition ? null : data.hosts.find((h) => h.id === source);
  const target = data.hosts.find((h) => h.id === destination);
  if (!target || (!addition && (!original || source === destination)))
    return null;
  const peers = data.hosts.filter((h) => h !== target && h !== original);
  // This independent scenario excludes both the candidate and any retiring
  // original. Only consume hypothetical space, once per selected pool.
  const fallback = new Map(peers.map((h) => [h.id, remaining(h)]));
  const matching =
    scaling &&
    !!data.policy_revision &&
    scaling.policy_revision === data.policy_revision;
  const available = remaining(target);
  const rows = (data.pools || [])
    .filter((p) => addition || p.hosts?.includes(source))
    .map((p) => {
      const matches = matching
        ? (scaling.repositories || []).flatMap((repo) =>
            (repo.pools || [])
              .filter((item) => item.pool_id === p.id)
              .map((item) => ({ repo, item })),
          )
        : [];
      const route = matches.length === 1 ? matches[0] : null;
      const profile = { ...route?.item.size_profile_resources, runners: 1 };
      const groups = matching
        ? (scaling.groups || []).filter((g) => g.pools?.includes(p.id))
        : [];
      const issues = [];
      if (!route) issues.push("Load matching scaling limits");
      if (!p.hosts?.includes(destination))
        issues.push("Different pool binding");
      if (!groups.length || groups.some((g) => !g.hosts?.includes(destination)))
        issues.push("Review group servers");
      if (
        !target.observation_fresh ||
        !target.last_observed_healthy ||
        target.backend_binding_status !== "bound_observation"
      )
        issues.push("Verify replacement inventory");
      if (target.mode !== "enabled" || target.new_claims_paused)
        issues.push("Replacement paused");
      if (
        [route?.item, route?.repo, ...groups, scaling?.global].some(
          (item) =>
            item?.placement_hold || item?.over_limit_new_placements_stopped,
        )
      )
        issues.push("Placement hold");
      const selected = chosen.includes(p.id);
      const fit = profileBottleneck(available, profile);
      const reserved = selected && !failed && fit?.count > 0;
      if (reserved) for (const k of dimensions) available[k] -= profile[k];
      const alternatives = peers.filter((h) => p.hosts?.includes(h.id));
      const backup =
        selected &&
        alternatives.find(
          (h) =>
            groups.length &&
            groups.every((g) => g.hosts?.includes(h.id)) &&
            profileBottleneck(fallback.get(h.id), profile)?.count > 0,
        );
      if (backup)
        for (const k of dimensions) fallback.get(backup.id)[k] -= profile[k];
      const historyHost = addition ? destination : source;
      return {
        backup: backup?.id,
        peers: alternatives.map((h) => h.id),
        id: p.id,
        repo: route?.repo.repository_id,
        size: route?.item.size_profile,
        issues,
        fit,
        selected,
        reserved,
        alternate: (p.hosts || []).filter((h) => h !== historyHost),
        charge: p.allocated?.runners,
        lanes: data.fleet_summary?.recent_lanes?.filter(
          (l) => l.host === historyHost && l.pool === p.id,
        ),
        preparations: data.fleet_summary?.dir_preparations?.filter(
          (l) => l.host === historyHost && l.pool === p.id,
        ),
      };
    });
  return { original, target, rows, available, peers, fallback };
}
export function dependencyChanges(previous, next) {
  return Object.keys(next).filter(
    (k) => previous && Object.hasOwn(previous, k) && previous[k] !== next[k],
  );
}

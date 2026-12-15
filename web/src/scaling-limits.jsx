import React, { useEffect, useRef, useState } from "react";

// ScalingLimitsSummary presents Desired Controller Policy, Effective Upstream
// Stock GARM Settings, and Live Charged Usage side-by-side without conflating
// them, and explicitly flags caps lowered below live usage.
const placementHolds = {
  ledger_reconciliation_required: "Ledger reconciliation required",
  ledger_budget_exceeded: "Ledger budget exceeded",
  ledger_budget_reached: "Ledger budget reached",
  host_paused: "New host placements paused",
  host_draining: "Host draining",
  host_observation_unavailable: "Fresh host observation required",
  host_observed_unhealthy: "Host reported unhealthy",
  ledger_pool_unassigned: "Pool has no ledger assignment",
  pool_profile_unverified: "Verified runner-size mapping required",
  repository_charge_attribution_incomplete: "Repository charge attribution is incomplete",
  upstream_pool_disabled: "Pool disabled in GARM",
  upstream_pool_ownership_conflict: "GARM pool ownership conflict",
  controller_runner_cap_zero: "Controller runner cap is zero",
  controller_runner_cap_exceeded: "Controller runner cap exceeded",
  controller_runner_cap_reached: "Controller runner cap reached",
};
const resources = value => value ? `${value.cpu_millis}m / ${value.ram_mib} MiB / ${value.runners} runner(s)${value.disk_mib>0?` / ${value.disk_mib} MiB disk`:""}` : "Unavailable";
const upstreamPoolStatus = {
  ownership_conflict: "GARM pool ownership conflicts with the controller policy",
  not_observed: "Pool absent from the authenticated settings snapshot",
};

export function placementHoldLabel(code) {
  return Object.hasOwn(placementHolds, code) ? placementHolds[code] : "Placement held";
}

function PlacementStatus({ entry, withinLimit, upstreamVerified = true }) {
  if (entry.over_limit_new_placements_stopped) return <span className="pill amber">Over limit — new placements stopped</span>;
  if (entry.placement_hold) return <span className="pill amber">{placementHoldLabel(entry.placement_hold)}</span>;
  if (!upstreamVerified) return <span className="pill amber">Upstream settings unverified</span>;
  return <span className="pill green">{withinLimit}</span>;
}

function SharedGroupCapacity({ group }) {
  const { limit, charged, charge_details: details } = group;
  if (!limit || !charged) return <div>Shared group charges unavailable</div>;
  const dimensions = [
    ["CPU", limit.cpu_millis, charged.cpu_millis],
    ["RAM", limit.ram_mib, charged.ram_mib],
    ...(limit.disk_mib > 0 ? [["disk", limit.disk_mib, charged.disk_mib]] : []),
    ["runner slots", limit.runners, charged.runners],
  ];
  const zero = dimensions.filter(([, cap]) => cap === 0).map(([name]) => name);
  const full = dimensions.filter(([, cap, used]) => cap > 0 && used >= cap).map(([name]) => name);
  return (
    <div className="shared-group-capacity">
      <div>{group.parent_id ? "Scaling group" : "Shared group"} {group.name || group.id} · {charged.runners}/{limit.runners} slots charged</div>
      {details ? <div>{details.unknown_runners} unknown · {details.unused_grant_runners} unused grants (included in charges)</div>
        : <div>Shared charge breakdown unavailable</div>}
      {zero.length > 0 && <div className="drain-warning">Zero shared budget for {zero.join(", ")}. <a href="#broker-policy">Review shared group limits</a>.</div>}
      {full.length > 0 && <div className="drain-warning">Shared limit reached for {full.join(", ")}. <a href="#lifecycle">Inspect retained charges and original outcomes</a>.</div>}
    </div>
  );
}

function PoolHoldAction({ hold, settingsObserved }) {
  switch (hold) {
    case "ledger_reconciliation_required":
      return <div><a href="#lifecycle">Review reconciliation and original outcomes</a></div>;
    case "pool_profile_unverified":
    case "ledger_pool_unassigned":
      return <div><a href="#pools">Verify the exact pool assignment and runner-size mapping</a></div>;
    case "upstream_pool_ownership_conflict":
    case "upstream_pool_disabled":
      return <div>Verify the exact pool and its reviewed settings in native GARM.</div>;
    default:
      return settingsObserved ? null : <div>Refresh to check for verified GARM settings.</div>;
  }
}

export function ScalingLimitsSummary({ read, initialView = null, overview = undefined, follow = false, reader, onStatus, onObservation }) {
  const [view, setView] = useState(initialView);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  const previous = useRef(overview);
  const active = useRef(null);
  // Only follow a summary that the operator loaded successfully. A failure
  // clears the view, so it takes another explicit read to resume.
  useEffect(() => {
    if (previous.current !== overview && follow && view) void load();
    previous.current = overview;
  }, [overview, follow, view]);
  useEffect(() => () => active.current?.abort(), []);

  React.useImperativeHandle(reader, () => ({load}));
  useEffect(() => { onStatus?.({busy, message}); }, [busy, message, onStatus]);

  async function load() {
    if (busy || active.current || typeof read !== "function") return;
    const controller = new AbortController();
    active.current = controller;
    const timeout = setTimeout(() => controller.abort(), 15000);
    setBusy(true);
    setMessage("");
    setView(null);
    onObservation?.(null);
    try {
      const next = await read({signal:controller.signal});
      if (controller.signal.aborted) throw new Error("Scaling summary read timed out.");
      setView(next);
      onObservation?.(next);
    } catch (err) {
      setView(null);
      setMessage(err instanceof Error && err.message ? err.message : "Scaling and limit summary is unavailable. Load it again to restore group warnings.");
    } finally {
      clearTimeout(timeout);
      active.current = null;
      setBusy(false);
    }
  }

  const groupsByPool = new Map();
  for (const group of view?.groups || []) {
    for (const pool of group.pools || []) {
      groupsByPool.set(pool, [...(groupsByPool.get(pool)||[]),group]);
    }
  }

  return (
    <section className="card management" id="scaling-limits" aria-label="Scaling and limit summary">
      <h2>Scaling, caps, weights, and desired vs upstream limits</h2>
      <p className="muted">
        Compares desired controller policy (ledger budgets, repository weights, pool caps, warm-idle targets, server groups)
        against live charged usage and effective upstream Stock GARM settings.
      </p>
      {typeof read === "function" && (
        <button type="button" className="quiet" disabled={busy} onClick={load}>
          {busy ? "Refreshing…" : view ? "Refresh scaling summary" : "Load scaling summary"}
        </button>
      )}
      {message && <p role="status" className="error">{message}</p>}
      {view && (
        <div className="scaling-summary-body">
          <p>Ledger snapshot {view.observed_at ? new Date(view.observed_at).toLocaleString() : "unavailable"}
            {Number.isSafeInteger(view.ledger_sequence) && ` · Sequence ${view.ledger_sequence}`}
            {Number.isSafeInteger(view.broker_policy_revision) && ` · Policy revision ${view.broker_policy_revision}`} · {view.upstream_observed_at
            ? `GARM settings captured ${new Date(view.upstream_observed_at).toLocaleString()}` : "GARM settings unavailable"}</p>
          <p className="muted">{view.policy_vs_upstream_notice}</p>
          <p className="muted">{view.lowering_cap_notice}</p>
          <p className="muted">{view.profile_change_notice}</p>
          {view.unattributed_charged_runners > 0 && <p>{view.unattributed_charged_runners} charged runners have unresolved repository ownership and remain included in ledger totals.</p>}

          <h3>Global and host controller budgets and charges</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Scope</th><th>Mode</th><th>Configured budget (CPU / RAM / Runners)</th><th>Ledger charges</th><th>Status</th></tr>
              </thead>
              <tbody>
                {[view.global, ...(view.hosts || [])].map((entry) => (
                  <tr key={entry.id}>
                    <td><strong>{entry.id}</strong></td>
                    <td>{entry.mode || "global"}{entry.observation_status && <div>Backend observation at capture: {entry.observation_status}{entry.observed_at && ` · ${new Date(entry.observed_at).toLocaleString()}`}</div>}</td>
                    <td>{resources(entry.budget)}</td>
                    <td>{resources(entry.allocated)}</td>
                    <td>
                      <PlacementStatus entry={entry} withinLimit="Within budget" />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <h3>Repository weights, pool caps, warm-idle targets &amp; upstream GARM settings</h3>
          <p>Placement explanations below describe recorded constraints at this snapshot. The current allocator decision is unavailable here. <a href="#demand-observer-status">Check observed demand and freshness</a>.</p>
          {view.repositories?.length > 0 ? (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Repository / Pool</th>
                    <th>Desired controller policy</th>
                    <th>Effective upstream GARM</th>
                    <th>Charged capacity</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {view.repositories.map((repo) => (
                    <React.Fragment key={repo.repository_id}>
                      <tr>
                        <td>
                          <strong>{repo.owner ? `${repo.owner}/${repo.name}` : repo.repository_id}</strong>
                          <div className="muted"><code>{repo.repository_id}</code></div>
                        </td>
                        <td>Weight {repo.controller_weight} · Cap {repo.controller_max_runners} runners</td>
                        <td>{repo.upstream_pool_balancing_type ? `Balancer: ${repo.upstream_pool_balancing_type}` : (view.upstream_garm_available ? "Not observed in GARM" : "Upstream GARM not connected")}</td>
                        <td>{repo.live_allocated_runners}{repo.charge_attribution === "incomplete" && <div>Partial attribution</div>}</td>
                        <td>
                          <PlacementStatus entry={repo} withinLimit="Within repository cap" />
                        </td>
                      </tr>
                      {(repo.pools || []).map((pool) => (
                        <tr key={pool.pool_id}>
                          <td>
                            ↳ Pool <code>{pool.pool_id}</code>
                            {pool.size_profile && <div className="muted">Size profile: <code>{pool.size_profile}</code> {pool.commissioned_size ? "(commissioned before first birth)" : `(rev ${pool.size_profile_sequence})`}</div>}
                          </td>
                          <td>Cap {pool.controller_max_runners} · Warm idle {pool.controller_warm_idle}
                            {pool.controller_min_prepared !== undefined && <div>Unregistered prepared minimum {pool.controller_min_prepared}</div>}
                            {pool.ledger_budget && <div>Ledger budget {resources(pool.ledger_budget)}</div>}
                          </td>
                          <td>
                            {pool.upstream_garm
                              ? `max=${pool.upstream_garm.max_runners}, min_idle=${pool.upstream_garm.min_idle_runners}, priority=${pool.upstream_garm.priority}, ${pool.upstream_garm.enabled ? "enabled" : "disabled"}`
                              : upstreamPoolStatus[pool.upstream_state] || "Upstream GARM settings unavailable"}
                            {pool.upstream_differs_from_controller && <div className="drain-warning">Differs from controller policy</div>}
                          </td>
                          <td>{pool.ledger_charged ? resources(pool.ledger_charged) : pool.live_allocated_runners}
                            {pool.preparation_state && <div>Includes one {pool.preparation_state === "prepared" ? "confirmed preparation" : "held preparation"} ({pool.preparation_state}){pool.preparation_size && <> · {resources(pool.preparation_size)}</>}</div>}
                          </td>
                          <td>
                            <PlacementStatus entry={pool} withinLimit="Within pool cap"
                              upstreamVerified={pool.upstream_state === "observed" && Boolean(pool.upstream_garm)} />
                            <PoolHoldAction hold={pool.placement_hold}
                              settingsObserved={pool.upstream_state === "observed" && Boolean(pool.upstream_garm)} />
                            {(() => {
                              const groups=groupsByPool.get(pool.pool_id)||[];
                              if (groups.length>1 && !(groups.length===2 && groups.some(parent=>!parent.parent_id && groups.some(child=>child.parent_id===parent.id)))) {
                                return <div>Shared group membership unverified</div>;
                              }
                              return groups.map(group=><SharedGroupCapacity key={group.id} group={group}/>);
                            })()}
                          </td>
                        </tr>
                      ))}
                    </React.Fragment>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="muted">No repositories configured in controller broker policy yet.</p>
          )}

          {view.groups?.length > 0 && (
            <>
              <h3>Server groups</h3>
              <ul>
                {view.groups.map((g) => (
                  <li key={g.id}>
                    <strong>{g.name || g.id}</strong>{g.parent_id && <> · scaling group within {view.groups.find(parent=>parent.id===g.parent_id)?.name || g.parent_id}</>} · hosts <code>{g.hosts.join(", ")}</code>, pools <code>{g.pools.join(", ")}</code> · {g.live_allocated_runners}/{g.controller_max_runners} slots charged
                    {g.limit && g.charged && <div>Budget {resources(g.limit)} · Charged {resources(g.charged)}</div>}
                    {g.over_limit_new_placements_stopped ? <> · <strong>Over limit — new placements stopped</strong></> :
                      g.placement_hold && <div>{placementHoldLabel(g.placement_hold)}</div>}
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}
    </section>
  );
}

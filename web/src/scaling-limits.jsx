import React, { useState } from "react";

// ScalingLimitsSummary presents Desired Controller Policy, Effective Upstream
// Stock GARM Settings, and Live Charged Usage side-by-side without conflating
// them, and explicitly flags caps lowered below live usage.
export function ScalingLimitsSummary({ read, initialView = null }) {
  const [view, setView] = useState(initialView);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  async function load() {
    if (busy || typeof read !== "function") return;
    setBusy(true);
    setMessage("");
    try {
      const next = await read();
      setView(next);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Scaling and limit summary is unavailable.");
    } finally {
      setBusy(false);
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
          <p className="muted">{view.policy_vs_upstream_notice}</p>
          <p className="muted">{view.lowering_cap_notice}</p>
          <p className="muted">{view.profile_change_notice}</p>

          <h3>Global &amp; host controller budgets vs live usage</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Scope</th><th>Mode</th><th>Desired budget (CPU / RAM / Runners)</th><th>Live charged usage</th><th>Status</th></tr>
              </thead>
              <tbody>
                {[view.global, ...(view.hosts || [])].map((entry) => (
                  <tr key={entry.id}>
                    <td><strong>{entry.id}</strong></td>
                    <td>{entry.mode || "global"}</td>
                    <td>{entry.budget.cpu_millis}m / {entry.budget.ram_mib} MiB / {entry.budget.runners}</td>
                    <td>{entry.allocated.cpu_millis}m / {entry.allocated.ram_mib} MiB / {entry.allocated.runners}</td>
                    <td>
                      {entry.over_limit_new_placements_stopped ? (
                        <span className="pill amber">Over limit — new placements stopped</span>
                      ) : (
                        <span className="pill green">Within budget</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <h3>Repository weights, pool caps, warm-idle targets &amp; upstream GARM settings</h3>
          {view.repositories?.length > 0 ? (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Repository / Pool</th>
                    <th>Desired controller policy</th>
                    <th>Effective upstream GARM</th>
                    <th>Live charged runners</th>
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
                        <td>{repo.live_allocated_runners}</td>
                        <td>
                          {repo.over_limit_new_placements_stopped
                            ? <span className="pill amber">Over limit — new placements stopped</span>
                            : <span className="pill green">Within cap</span>}
                        </td>
                      </tr>
                      {(repo.pools || []).map((pool) => (
                        <tr key={pool.pool_id}>
                          <td>
                            ↳ Pool <code>{pool.pool_id}</code>
                            {pool.size_profile && <div className="muted">Size profile: <code>{pool.size_profile}</code> (rev {pool.size_profile_sequence})</div>}
                          </td>
                          <td>Cap {pool.controller_max_runners} · Warm idle {pool.controller_warm_idle}</td>
                          <td>
                            {pool.upstream_garm
                              ? `max=${pool.upstream_garm.max_runners}, min_idle=${pool.upstream_garm.min_idle_runners}, priority=${pool.upstream_garm.priority}, ${pool.upstream_garm.enabled ? "enabled" : "disabled"}`
                              : "Upstream GARM settings unavailable"}
                            {pool.upstream_differs_from_controller && <div className="drain-warning">Differs from controller policy</div>}
                          </td>
                          <td>{pool.live_allocated_runners}</td>
                          <td>
                            {pool.over_limit_new_placements_stopped
                              ? <span className="pill amber">Over limit — new placements stopped</span>
                              : <span className="pill green">Within cap</span>}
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
                    <strong>{g.id}</strong>: hosts <code>{g.hosts.join(", ")}</code>, pools <code>{g.pools.join(", ")}</code> · cap {g.controller_max_runners}, live {g.live_allocated_runners}
                    {g.over_limit_new_placements_stopped && <> — <strong>Over limit — new placements stopped</strong></>}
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

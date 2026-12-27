import {ReviewReturn} from "./workflow-review.jsx";
import {CapacityFit} from "./capacity-fit.jsx";
import {scopeStatus} from "./fleet-scopes.js";
import React from "react";
import {useRepositorySelection} from "./repository-selection.jsx";
import {placementHoldLabel} from "./scaling-limits.jsx";

function hold(entry) {
  if (entry.over_limit_new_placements_stopped) return "Over limit";
  if (entry.placement_hold) return placementHoldLabel(entry.placement_hold);
  if (entry.controller_max_runners === 0) return "Zero runner cap";
  if (Number.isSafeInteger(entry.controller_max_runners) && entry.live_allocated_runners>=entry.controller_max_runners) return "Runner maximum reached";
  if (entry.charge_attribution === "incomplete") return "Charges incomplete";
  return "";
}

const ReadinessFilter=React.createContext("");
function Evidence({kind, name, when = undefined, revision = undefined, reason, target, children}) {
  const query=React.useContext(ReadinessFilter);
  if(query && ![kind,name,reason].join(" ").toLowerCase().includes(query)) return null;
  return <tr><th scope="row"><small>{kind}</small><br/>{name}</th>
    <td>{reason || "Review required"}</td>
    <td>{when ? <time dateTime={when}>{new Date(when).toLocaleString()}</time> : revision === undefined ? "Unobserved" : "Revision "+revision}</td>
    <td><a href={"#"+target}>{children}</a></td></tr>;
}

export function Commissioning({requestSummary, status, scopes, writer, data, hosts, scaling, catalog, canRead, interrupted}) {
  const {plan} = useRepositorySelection();
  const [query, setQuery] = React.useState("");
  const mismatch = !!scaling?.policy_revision && scaling.policy_revision!==data.policy_revision;
  if (interrupted || mismatch) scaling=null;
  const changed = scopes && (data.fleet_policy_generation && scopes.generation!==data.fleet_policy_generation ||
    scaling?.broker_policy_revision!==undefined && scopes.revision!==scaling.broker_policy_revision);
  if (changed || interrupted) scopes=null;
  const repositories = scaling?.repositories || [];
  const groups = scaling?.groups || [];
  const mapped = new Set(repositories.flatMap(r => (r.pools || []).map(p => p.pool_id)));
  const pending = data.pools.filter(p => !mapped.has(p.id));
  const verified = plan.filter(r => r.registration);
  const block = interrupted ? "Monitoring interrupted. Refresh the overview."
    : data.guarded_inventory_hold ? "Inventory incomplete. Reconcile before placement."
    : data.fleet_console ? "Review activation on the active writer."
    : !data.admission_ready ? "Admission paused. Inspect reconciliation."
    : !data.experimental_provisioning_enabled ? "Provisioning off. Review installed authorization."
    : "Admission open at capture. Verify each route on the active writer.";
  return <section className="card commissioning" id="commissioning" aria-labelledby="commission-title">
    <h2 id="commission-title">Commissioning and readiness</h2><ReviewReturn/>
    <p role="status"><strong>{block}</strong> Site qualification and owner approval must be checked separately.</p>
    <ol className="journey">
      <li>{catalog ? <a href="#github-repository-catalog">Select GitHub repositories</a> : "Configure the GitHub App catalog"}
        <small>{catalog ? plan.length+" selected this session" : "Ask the administrator to attach the installation reader."}</small></li>
      <li><a href="#servers">Verify registrations and servers</a>
        <small>{verified.length} of {plan.length} selected links checked · {hosts.length} servers configured</small></li>
      <li><a href="#profiles">Choose runner sizes</a>
        <small>Inspect host reserves and compare mixed sizes before mapping pools.</small></li>
      <li><a href="#broker-policy">Assign a shared group</a>
        <small>Check membership, limits, priority and weight. Keep guarded idle at zero.</small></li>
      <li><a href={canRead ? "#scaling-limits" : "#pools"}>Review before activation</a>
        <small>Compare saved policy and GARM. Activate only approved placements on the writer.</small></li>
    </ol>
    {canRead && requestSummary && <div className="op-tools">
      <button className="quiet" type="button" disabled={interrupted||status?.busy} onClick={requestSummary}>Check saved capacity</button>
      <span role="status">{status?.busy ? "Reading scaling summary…" : status?.message || (mismatch ? "Policy changed. Refresh the overview and read capacity again." : "")}</span>
    </div>}
    {changed && <p role="alert">Writer or policy revision changed. Refresh the overview, capacity and commissioned pools.</p>}
    {writer && <p><a href="#commissioned-pools">Load commissioned pools and review activation</a>
      {scopes ? " · Writer generation "+scopes.generation+", revision "+scopes.revision+" · "+scopes.scopes.length+" routes at last read" : " · No route readback for this snapshot"}</p>}
    {!scaling && <p>{canRead ? <a href="#scaling-limits">Load the scaling summary</a> : "Connect to a console with scaling summary access"} to check saved repositories, pools and groups for this snapshot.</p>}
    {scaling && <p>{repositories.length} saved {repositories.length===1?"repository":"repositories"} · {groups.length} {groups.length===1?"group":"groups"} · GARM settings {scaling.upstream_observed_at ? new Date(scaling.upstream_observed_at).toLocaleString() : "unavailable"}.
      {" "}<a href="#scaling-limits">Refresh limits and check differences</a>.</p>}
    <label>Filter commissioning records <input type="search" value={query} onChange={e=>setQuery(e.target.value)} placeholder="Name, ID, type or status"/></label>
    <ReadinessFilter.Provider value={query.trim().toLowerCase()}>
    <div className="table-wrap"><table aria-label="Commissioning evidence"><thead><tr>
      <th>Scope</th><th>Last known state</th><th>Observation</th><th>Next check</th>
    </tr></thead><tbody>
      {scopes?.scopes.map(s => <Evidence key={JSON.stringify([s.host,s.group_id,s.repository_id,s.pool_id])}
        kind="Writer route" revision={scopes.revision} name={[s.host,s.group_id,s.repository_id,s.pool_id].join(" / ")}
        reason={scopeStatus[s.status]} target="commissioned-pools">Check profile {s.size_profile || "mapping"} and review placement</Evidence>)}
      {hosts.map(h => <Evidence key={h.id} kind="Server" name={h.id} when={h.observed_at}
        reason={h.backend_binding_status !== "bound_observation" ? "Connection unverified" : !h.observation_fresh ? "Fresh reading required" :
          !h.last_observed_healthy ? "Unhealthy" : h.mode && h.mode !== "enabled" ? "Server "+h.mode : h.new_claims_paused ? "Placement paused" : h.runner_states?.held ? "Unresolved original" : "Healthy at observation"}
        target={"server-"+encodeURIComponent(h.id)}>Inspect connection and reserves</Evidence>)}
      {plan.filter(r => !r.registration || !repositories.some(s => s.repository_id === r.registration)).map(r =>
        <Evidence key={"selection"+r.id} kind="Selected" when={r.registration ? r.registrationObservedAt : undefined} name={r.owner+"/"+r.name} reason={r.registration ? "Policy link unconfirmed" : "Registration unverified"}
          target={r.registration ? "broker-policy" : "servers"}>{r.registration ? "Check saved UUID and pools" : "Verify in stock GARM handoff"}</Evidence>)}
      {repositories.map(r => <React.Fragment key={"repo"+r.repository_id}>
        <Evidence kind="Repository" name={r.owner ? r.owner+"/"+r.name : r.repository_id} when={scaling.observed_at}
          reason={hold(r) || (!r.pools?.length ? "No pool assigned" : r.live_allocated_runners+" charged · cap "+r.controller_max_runners)}
          target="broker-policy">Review limits and weight</Evidence>
        {r.pools?.map(p => <Evidence key={p.pool_id} kind="Pool" name={p.pool_id} when={scaling.upstream_observed_at}
          reason={hold(p) || (!scaling.upstream_garm_available || !scaling.upstream_observed_at || p.upstream_state !== "observed" || !p.upstream_garm ? "GARM unverified" :
            !p.upstream_garm.enabled ? "Disabled in GARM" : p.upstream_differs_from_controller ? "Settings differ" :
            !p.size_profile ? "Verify size mapping" : p.size_profile+" · check placement")}
          target="scaling-limits">Compare size, cap and GARM settings</Evidence>)}
      </React.Fragment>)}
      {pending.map(p => <Evidence key={"pool"+p.id} kind="Pool" name={p.id} when={data.observed_at}
        reason="Policy mapping unconfirmed" target="pools">Inspect assigned servers</Evidence>)}
      {groups.map(g => <Evidence key={"group"+g.id} kind="Group" name={g.name || g.id} when={scaling.observed_at}
        reason={hold(g) || (g.limit && g.charged ? g.charged.runners+" charged · cap "+g.limit.runners : "Shared charges unavailable")}
        target="scaling-limits">Review shared headroom and members</Evidence>)}
      <tr className="no-match"><td colSpan={4}>{query ? "No matching records. Clear the filter to see every resource." : "No evidence loaded. Check saved capacity or inspect a server."}</td></tr>
    </tbody></table></div>
    </ReadinessFilter.Provider>
    {scaling && <CapacityFit hosts={hosts} summary={scaling}/>}
    <details><summary>Resume or activate a reviewed route</summary>
      <p>Reload the catalog and verify each existing registration by GitHub identity and GARM UUID. Read saved pools and groups before creating anything. After an interrupted write, check its original outcome first.</p>
      <p>On the active writer, review commissioned pools, confirm fresh complete inventory, exact profile and approved demand, then use the individual placement review and confirmation. A policy save alone cannot commission a route. Verify the new state with fresh reads. Keep unrelated routes disabled.</p>
    </details>
  </section>;
}

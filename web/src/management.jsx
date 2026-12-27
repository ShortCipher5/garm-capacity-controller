import {ResourceFields, ResourceReview} from "./policy-templates.jsx";
import {readResourceChange} from "./policy-templates.js";
import {HostBudgetDraft} from "./host-budget-draft.jsx";
import {saveFleetChange} from "./fleet-policy-client.js";
import {PolicyReceipt,pendingPolicyRequest,rememberPolicyRequest,newFleetOperationID} from "./policy-receipt.jsx";
import React, { useEffect, useRef, useState } from "react";
import { readBudget, budgetFromHeadroom, budgetWarnings } from "./budget-review.js";
import { applyPolicyChange } from "./client.js";

const labels = {
  global_budget: "Global budget",
  host_fair_use: "Shared server resource policy",
  host_budget: "Host budget",
  host_headroom: "Reserved server headroom",
  host_mode: "Server lifecycle",
  host_metadata: "Server metadata & group eligibility",
  host_decommission: "Decommission server from controller",
  host_draft_remove: "Remove unused server enrollment",
  pool_budget: "Ledger pool budget",
  pool_detach_host: "Detach stopped host from ledger pool",
};

function activationBlockers(host, data) {
  if (!host || host.mode === "enabled") return [];
  return [
    !data.experimental_provisioning_enabled && "Gateway provisioning is off.",
    !data.admission_ready && "Authoritative inventory has not completed reconciliation.",
    host.backend_binding_status !== "bound_observation" && "An authenticated backend binding is required.",
    (!host.observation_fresh || !host.last_observed_healthy) && "A fresh healthy backend observation is required.",
    !data.pools.some(pool => pool.hosts?.includes(host.id)) && "No ledger pool is configured to place runners here.",
    !(host.budget.cpu_millis > 0 && host.budget.ram_mib > 0 && host.budget.runners > 0) && "Positive CPU, memory and runner budgets are required.",
  ].filter(Boolean);
}

export function Management({ data, refresh, hostRequest, readHostLifecycle }) {
  const [action, setAction] = useState("host_mode"), [target, setTarget] = useState(data.hosts[0]?.id || ""), [review, setReview] = useState(null), [message, setMessage] = useState(""), [busy, setBusy] = useState(false);
  const generation = data.fleet_policy_generation;
  const enabled = data.management_enabled || !!generation;
  const scope = generation ? "fleet-host-"+generation : "gateway";
  const originalReceipt=()=>pendingPolicyRequest(scope)||(generation?pendingPolicyRequest("fleet-host"):"");
  const [pendingReceipt,setPendingReceipt] = useState(originalReceipt);
  useEffect(()=>{setPendingReceipt(originalReceipt());setReview(null);},[scope]);
  const [budgetDraft,setBudgetDraft] = useState(null);
  const budgetForm=useRef(null);
  const [confirmedHostReceipt,setConfirmedHostReceipt]=useState("");
  const pendingWrite=!!pendingReceipt&&pendingReceipt!==confirmedHostReceipt;
  const [lifecycle,setLifecycle] = useState(null), [lifecycleMessage,setLifecycleMessage] = useState("");
  const lifecycleReader = useRef(readHostLifecycle);
  lifecycleReader.current = readHostLifecycle;
  const token = useRef(null), active = useRef(null), mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; active.current?.abort(); if (token.current) token.current.value = ""; }; }, []);
  useEffect(() => {
    if (!hostRequest || active.current) return;
    if (token.current) token.current.value = "";
    setAction(hostRequest.action || "host_mode");
    setTarget(hostRequest.host);
    setReview(null);
    setBudgetDraft(null);
    setMessage("");
  }, [hostRequest]);
  useEffect(() => {
    if (!(["host_decommission","host_mode"].includes(action) || (generation && ["host_budget","host_headroom"].includes(action))) || !target || !enabled || !lifecycleReader.current) return;
    const controller = new AbortController();
    const timeout = setTimeout(()=>controller.abort(),10000);
    let active = true;
    setLifecycle(null);
    setLifecycleMessage("Loading verified server lifecycle state.");
    lifecycleReader.current(target,{signal:controller.signal}).then(value=>{
      if (active && !controller.signal.aborted && value.host_id===target && value.policy_revision===data.policy_revision) {
        setLifecycle(value);
        setLifecycleMessage("");
      } else if (active) setLifecycleMessage("Server lifecycle could not be verified against this revision. Refresh the dashboard.");
    }).catch(()=>{
      if (active) setLifecycleMessage("Server lifecycle unavailable. Refresh the dashboard before decommissioning.");
    }).finally(()=>clearTimeout(timeout));
    return ()=>{active=false;clearTimeout(timeout);controller.abort();};
  },[action,target,enabled,generation,data.policy_revision,data.epoch,data.observed_at]);
  const choices = action.startsWith("pool_") ? data.pools : data.hosts;
  const selected = action === "global_budget" ? data.global : choices.find((v) => v.id === target);
  const current = lifecycle?.host_id===target && lifecycle.policy_revision===data.policy_revision ? lifecycle : null;
  const reportedBlockers = current?.activation_blockers?.map(blocker => blocker === "No ledger pool includes this server."
    ? "No ledger pool is configured to place runners here." : blocker);
  const blockers = action === "host_mode" ? reportedBlockers || activationBlockers(selected, data) : [];
  const retireBlockers = action === "host_decommission" ? current?.decommission_blockers || [lifecycleMessage || "Verified server lifecycle is required."] : [];
  const activationUnavailable = review?.mode === "enabled" && blockers.length > 0;
  const headroomAction = action === "host_headroom";
  const budgetAction = action.endsWith("_budget") || headroomAction;
  const detectedTotals = generation ? current?.commissioned_budget : selected?.detected;
  const headroomAvailable = ["cpu_millis","ram_mib","disk_mib"].every(key=>Number.isSafeInteger(detectedTotals?.[key]) && detectedTotals[key] > 0);
  const readProposedBudget = form => headroomAction ? budgetFromHeadroom(form, detectedTotals) : readBudget(form);
  const detachHosts = action === "pool_detach_host" && selected?.hosts?.length>1 ?
    data.hosts.filter(host=>selected.hosts.includes(host.id) && ["disabled","draining"].includes(host.mode)) : [];
  const draftRemovable = !data.experimental_provisioning_enabled && selected?.mode === "disabled"
    && selected.backend_binding_status === "unbound" && !selected.last_observed_healthy
    && !data.pools.some(pool => pool.hosts?.includes(target)) && data.hosts.length > 1;
  const decommissionable = action === "host_decommission" && selected && current?.decommission_ready === true && retireBlockers.length === 0;
  function changeAction(value) {
    const nextChoices = value.startsWith("pool_") ? data.pools : data.hosts;
    setBudgetDraft(null);
    setAction(value);
    if (!nextChoices.some(choice => choice.id === target)) setTarget(nextChoices[0]?.id || "");
    setMessage("");
  }
  function prepare(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget), change = { revision: data.policy_revision, action, target: action === "global_budget" ? "" : target, reason: String(form.get("reason")).trim() };
    if (action === "host_fair_use") {
      try { Object.assign(change,readResourceChange(form,data.fair_use_templates || {}));
        if (change.action === "fair_use_template" && !change.fair_use && data.hosts.some(h=>h.fair_use_parent===change.parent)) {
          throw Error("Unlink all servers, including local overrides, before deleting a policy.");
        } } catch (error) { setMessage(error.message); return; }
    } else if (action === "host_mode") {
      change.mode = String(form.get("mode"));
      if (change.mode === "enabled" && blockers.length) return;
    } else if (action === "host_metadata") {
      const label = String(form.get("meta_label") || "").trim();
      const notes = String(form.get("meta_notes") || "").trim();
      const groupsRaw = String(form.get("meta_groups") || "").trim();
      const eligible_groups = groupsRaw ? groupsRaw.split(",").map(s => s.trim()).filter(Boolean) : [];
      change.metadata = { label, notes, eligible_groups };
    } else if (action === "pool_detach_host") {
      change.host = String(form.get("detached_host") || "");
      if (!detachHosts.some(host=>host.id===change.host)) return;
    } else if (budgetAction) {
      try { change.budget = readProposedBudget(form); if (headroomAction) change.action = "host_budget"; } catch (error) { setMessage(error.message); return; }
    }
    if (action === "host_draft_remove" && !draftRemovable) return;
    if (action === "host_decommission" && !decommissionable) return;
    if (!change.reason) { setMessage("A reason is required for the audit trail."); return; }
    change.request_id = generation ? newFleetOperationID() : crypto.randomUUID();
    setMessage(""); setReview(change);
  }
  async function apply(event) {
    event.preventDefault();
    if (pendingWrite || active.current || activationUnavailable || (review.action === "host_draft_remove" && !draftRemovable) || (review.action === "host_decommission" && !decommissionable)) return;
    const credential = token.current.value; token.current.value = "";
    const controller = new AbortController(); active.current = controller; setBusy(true); setMessage("");
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      rememberPolicyRequest(review.request_id,scope);
      if (generation) {
        const {request_id,...host_change} = review;
        await saveFleetChange(credential,generation,{host_change},{operationId:request_id,signal:controller.signal});
      } else {
        await applyPolicyChange(credential, review, { signal: controller.signal });
      }
      if (!mounted.current) return;
      rememberPolicyRequest("",scope); setPendingReceipt("");
      setReview(null); setBudgetDraft(null);
      if (review.action === "host_draft_remove" || review.action === "host_decommission") setTarget(data.hosts.find(host => host.id !== review.target)?.id || "");
      setMessage(review.action === "host_draft_remove"
        ? "Unused discovery enrollment removed. Its alias remains reserved."
        : review.action === "host_decommission"
          ? "Server decommissioned from controller management. Active controller enrollment and monitor adoption were revoked, audit history was preserved, and host infrastructure was not modified or destroyed."
          : review.action === "host_metadata"
            ? "Operator metadata saved. Verified connection, trust, boot, and storage identity were not modified."
            : generation ? "The active writer recorded the policy change. Existing reservations remain charged." : "Policy saved. Admission changes require fresh authoritative reconciliation. Existing resources remain charged.");
      await refresh();
    } catch (error) {
      if (mounted.current) {
        if(error.operationId===review.request_id)setPendingReceipt(review.request_id);
        else {rememberPolicyRequest("",scope);setPendingReceipt("");}
        setMessage(error.message);
      }
    }
    finally { clearTimeout(timeout); active.current = null; if (mounted.current) setBusy(false); }
  }
  if (!enabled) return null;
  return <section id="management" className="card management">
    <h2>Ledger policy management</h2>
    {generation && <p>The active writer permits changes to commissioned servers with the enrolled operator certificate and management token. Host budgets must fit within the commissioned limits. To safely detach and remove a drained server and its pools while preserving historical bindings, use <a href="#garm-management">Repositories → Commissioned pools → Review drain &amp; detach</a>.</p>}
    <p>Separate write authorization required. These controls change declared admission policy, not Garm pool registration, labels, idle counts or actual runner placement.</p>
    {action === "host_mode" && selected?.backend_binding_status === "legacy_scope_import_required" && <p className="error">This host has a legacy scope exclusion. A mode change cannot import, reset or clear it. Qualified scope import is not implemented.</p>}
    <p className="drain-warning">Pause and request drain close new ledger claims. Already admitted work can finish and existing idle runners may still receive jobs. Drain confirmation and removal of placed servers require authoritative retirement evidence.</p>
    {blockers.length > 0 && <div aria-label="Server placement prerequisites"><p>Activation is blocked.</p><ul>{blockers.map(blocker => <li key={blocker}>{blocker}</li>)}</ul></div>}
    {!review&&selected&&(headroomAction||action==="host_budget")&&<HostBudgetDraft key={JSON.stringify([action,target,generation])}
      target={target} generation={generation} action={action} base={selected.budget} totals={detectedTotals}
      revision={data.policy_revision} draft={budgetDraft?.key===`${action}:${target}:${data.policy_revision}`?budgetDraft.value:null}
      pending={pendingReceipt&&pendingReceipt!==confirmedHostReceipt} restore={value=>{
        const form=budgetForm.current;
        if(!form||active.current)return;
        for(const k of ["cpu_millis","ram_mib","disk_mib","runners"])
          form.elements.namedItem(k).value=String(headroomAction&&k!=="runners"?detectedTotals[k]-value[k]:value[k]);
        setBudgetDraft({key:`${action}:${target}:${data.policy_revision}`,value});
        setMessage("Recovered proposed budget. Review current commitments and enter a new audit reason.");
      }}/>}
    {!review ? <form ref={budgetForm} key="edit-policy" onSubmit={prepare} onChange={event=>{if(budgetAction){try{setBudgetDraft({key:`${action}:${target}:${data.policy_revision}`,value:readProposedBudget(new FormData(event.currentTarget))});}catch{setBudgetDraft(null);}}}}>
      <label>Policy control<select value={action} onChange={(e) => changeAction(e.target.value)}>{Object.entries(labels).filter(([value])=>!generation || ["host_mode","host_headroom","host_budget","host_metadata","host_fair_use"].includes(value)).map(([value, label]) => <option value={value} key={value}>{label}</option>)}</select></label>
      {action !== "global_budget" && <label>Policy target<select value={target} onChange={(e) => {setBudgetDraft(null);setTarget(e.target.value);}}>{choices.map((v) => <option key={v.id} value={v.id}>{v.id}</option>)}</select></label>}
      {action === "host_fair_use" ? <ResourceFields key={JSON.stringify([target,data.policy_revision])} templates={data.fair_use_templates} selected={selected} hosts={data.hosts}/> : action === "host_mode" ? <label>New host mode<select key={target} name="mode" defaultValue="disabled"><option value="disabled">Pause new claims</option><option value="draining">Request drain</option><option value="enabled" disabled={blockers.length > 0}>Enable placement after reconciliation</option></select></label> : action === "host_metadata" ? <div className="metadata-fields" key={`meta:${target}:${data.policy_revision}`}>
        <p className="muted">Use <a href="#broker-policy">server group policy</a> to assign this host. Edit connection and trust through re-enrollment.</p>
        <label>Operator label<input name="meta_label" maxLength={80} defaultValue={selected?.metadata?.label ?? ""} placeholder="Optional human label (no secrets)" /></label>
        <label>Operator notes<input name="meta_notes" maxLength={256} defaultValue={selected?.metadata?.notes ?? ""} placeholder="Optional maintenance or rack notes" /></label>
        <label>Group preferences (comma-separated)<input name="meta_groups" maxLength={256} defaultValue={selected?.metadata?.eligible_groups?.join(", ") ?? ""} placeholder="e.g. linux-small, linux-medium" /></label>
      </div> : budgetAction && <div className="budget-fields" key={`${action}:${target}:${data.policy_revision}:${headroomAvailable}`}>
        {[["cpu_millis", "CPU millicores"], ["ram_mib", "memory MiB"], ["disk_mib", "disk MiB"], ["runners", "runners"]].map(([key, label]) => {
          const reserve = headroomAction && key !== "runners";
          const initial = reserve ? (headroomAvailable && selected.budget[key] > 0 ? Math.max(0, detectedTotals[key] - selected.budget[key]) : "") : selected?.budget[key] ?? "";
          return <label key={key}>{reserve ? "Reserve" : "Budget"} {label}
            <input type="number" name={key} min="0" max={reserve && headroomAvailable ? detectedTotals[key] - (key === "disk_mib" ? 1 : 0) : Number.MAX_SAFE_INTEGER} step="1" defaultValue={initial} required/>
          </label>;
        })}
      </div>}
      {headroomAction && <p>{headroomAvailable ? `The proposed runner ceilings equal ${generation ? "the commissioned runner budgets" : "the last discovered totals"} minus your reserves. Review the resulting limits before saving.` : generation ? "Positive commissioned CPU, memory and disk ceilings are required for a headroom calculation. Use Host budget to review individual limits." : "Run server discovery to obtain CPU, RAM and storage totals before editing reserved headroom."}</p>}
      {action === "pool_detach_host" && <>
        <p>The pool must retain another host. The ledger checks reservations, inventory, grants and immutable bindings before updating membership.</p>
        {detachHosts.length>0 && <label>Stopped pool host<select name="detached_host" key={target}>
          {detachHosts.map(host=><option key={host.id}>{host.id}</option>)}
        </select></label>}
      </>}
      {current && ["host_mode","host_decommission"].includes(action) && <dl aria-label="Verified server lifecycle">
        <dt>Controller charges</dt><dd>{current.active_reservations} active, {current.unknown_reservations} unknown or failed, {current.unused_grants} unused grant(s){current.preparations>0&&`, ${current.preparations} charged preparation(s)`}</dd>
        <dt>Observed inventory</dt><dd>{current.inventory_count}</dd>
        <dt>Ledger pools</dt><dd>{current.pools.join(", ") || "None"}</dd>
        <dt>Server groups</dt><dd>{current.groups.join(", ") || "None"}</dd>
        <dt>Native domain bindings</dt><dd>{current.native_domain_bindings}</dd>
        {current.enrollment_review && <><dt>Original enrollment review</dt><dd><code>{current.enrollment_review.id}</code> · {current.enrollment_review.profile_id}</dd></>}
        <dt>Connected enrollment</dt><dd>{current.connected_enrollment?.id || "None"}</dd>
        <dt>Monitor adoption</dt><dd>{current.monitor_adoption?.collector || "Unavailable"}</dd>
      </dl>}
      {action === "host_decommission" && <div aria-label="Server controller decommission readiness">
        <p>Controller decommission removes this server from controller management, revokes active controller enrollment and monitor adoption, and preserves audit history. It does not wipe, power off, or destroy the server or its storage.</p>
        {retireBlockers.length > 0 ? <div><p>Controller decommission is blocked:</p><ul>{retireBlockers.map(blocker => <li key={blocker}>{blocker}</li>)}</ul></div> : <p>Pre-checks passed in this snapshot; the ledger re-verifies zero reservations, zero live inventory, and zero pool/group links atomically before committing.</p>}
      </div>}
      {action === "host_draft_remove" && <p>{draftRemovable
        ? "The ledger checks for retained state before removing an unused discovery enrollment."
        : "Removal is blocked. Only an unused, unbound, disabled discovery enrollment can be removed here."}</p>}
      {budgetAction && <BudgetWarnings selected={selected} budget={budgetDraft?.key === `${action}:${target}:${data.policy_revision}` ? budgetDraft.value : selected?.budget} host={!generation && (action === "host_budget" || headroomAction)} />}
      <label>Audit reason<input name="reason" maxLength={256} required placeholder="No credentials or sensitive data" /></label>
      <button className="primary" type="submit" disabled={!selected || (headroomAction && !headroomAvailable) || (action === "pool_detach_host" && detachHosts.length===0) || (action === "host_draft_remove" && !draftRemovable) || (action === "host_decommission" && !decommissionable)}>Review change</button>
    </form> : <form key="review-policy" onSubmit={apply}>
      <h3>Review policy change</h3>
      <p>{labels[review.action] || labels.host_fair_use}{review.target ? `: ${review.target}` : ""}{review.host ? ` · ${review.host}` : ""}</p>
      {review.mode ? <p>New mode: {review.mode}{review.mode === "draining" && " (awaiting retirement evidence)"}</p> : review.metadata ? <p>Operator metadata: label={review.metadata.label || "(none)"}, notes={review.metadata.notes || "(none)"}, eligible groups={review.metadata.eligible_groups?.length ? review.metadata.eligible_groups.join(", ") : "(none)"}. Connection, trust, boot, and storage identity remain untouched.</p> : review.budget && <p>New declared budget: {review.budget.cpu_millis} millicores, {review.budget.ram_mib} MiB memory, {review.budget.disk_mib === 0 ? "unconstrained disk" : `${review.budget.disk_mib} MiB disk`}, {review.budget.runners} runners</p>}
      {review.action === "host_decommission" && <p className="drain-warning">Confirm controller decommission for <code>{review.target}</code>: removes the server record from active controller management and atomically revokes its controller enrollment and monitor adoption while preserving audit history. Physical host/storage infrastructure is NOT wiped or destroyed.</p>}
      {review.action === "host_draft_remove" && <p>This permanently removes the unused local enrollment and reserves its alias. Any configured connection stays in the connection catalog.</p>}
      <ResourceReview review={review} selected={selected} hosts={data.hosts} templates={data.fair_use_templates}/>
      {review.budget && <BudgetWarnings selected={selected} budget={review.budget} host={review.action === "host_budget"} />}
      <p>Audit reason: {review.reason}</p>
      <p>Original policy request <code>{review.request_id}</code></p>
      {review.revision !== data.policy_revision && <p className="error">Policy changed since review. Cancel and review again.</p>}
      <label>Management write token<input ref={token} type="password" autoComplete="off" spellCheck={false} required disabled={busy} /></label>
      <p className="muted">Distinct from the read token. Used once and cleared when submitted. Never stored.</p>
      <button className="primary" type="submit" disabled={pendingWrite || busy || activationUnavailable || (review.action === "host_draft_remove" && !draftRemovable) || (review.action === "host_decommission" && !decommissionable) || review.revision !== data.policy_revision}>{busy ? "Applying…" : "Apply reviewed change"}</button>
      <button className="quiet" type="button" disabled={busy} onClick={() => { if (token.current) token.current.value = ""; setReview(null); setBudgetDraft(null); setMessage(""); }}>Cancel review</button>
    </form>}
    {message && <p role="status">{message}</p>}
    {pendingWrite&&<p>Verify the original request before another submission. A missing receipt leaves its outcome unresolved.</p>}
    <PolicyReceipt generation={generation} kind="mutate_host_policy" pending={pendingReceipt} onConfirmed={id=>{
      if (id===pendingReceipt) {rememberPolicyRequest("",scope);if(generation&&pendingPolicyRequest("fleet-host")===id)rememberPolicyRequest("","fleet-host");setConfirmedHostReceipt(id);}
      if (review?.request_id===id) setReview(null);
    }}/>
  </section>;
}

export function BudgetWarnings({selected,budget,host}) {
 const warnings=budgetWarnings(selected,budget,host);
 return warnings.length ? <div role="status" aria-label="Budget review warnings"><ul>{warnings.map((warning,index)=><li key={index}>{warning}</li>)}</ul></div> : null;
}

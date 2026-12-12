import {PolicyReceipt,pendingPolicyRequest,rememberPolicyRequest,newFleetOperationID} from "./policy-receipt.jsx";
import {saveFleetChange} from "./fleet-policy-client.js";
import React, { useRef, useState } from "react";
import { pauseRepositoryClaims, resumeRepositoryClaims, unlinkRepository, removeGarmRepository, applyStockRepositoryLifecycle } from "./garm-client.js";

// RepositoryLifecyclePanel clearly separates three distinct repository operations:
// 1. Pause/drain controller claims (sets repo & pool caps/warm-idle to 0).
// 2. Unlink from controller policy only (preserves audit, leaves GARM & GitHub untouched).
// 3. Remove upstream GARM registration (compatible backend only; fails closed 501 on stock GARM v0.2.2; never deletes GitHub repo).
export function RepositoryLifecyclePanel({ repositories = [], readLifecycle, initialView = null, fleetGeneration, fleetMode = Boolean(fleetGeneration) }) {
  const [selectedID, setSelectedID] = useState(initialView?.repository_id || repositories[0]?.id || "");
  const [view, setView] = useState(initialView);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [confirmAction, setConfirmAction] = useState(null); // "pause" | "unlink" | "remove"
  const [reason, setReason] = useState("");
  const tokenRef = useRef(null);
  const [pendingReceipt,setPendingReceipt] = useState(()=>pendingPolicyRequest("fleet-repository"));

  const repoID = repositories.some(repo=>repo.id===selectedID) ? selectedID : repositories[0]?.id || "";
  const current = view?.repository_id===repoID ? view : null;
  const canWrite = current?.management_enabled===true;
  const canChangeClaims = canWrite || !!fleetGeneration;

  async function inspect(id = repoID,poolRecipeID = "") {
    if (!id || typeof readLifecycle !== "function") return;
    setBusy(true);
    setMessage("");
    setConfirmAction(null);
    setView(null);
    try {
      const next = await readLifecycle(id,{poolRecipeID});
      if (next?.repository_id!==id) throw new Error("Unexpected repository lifecycle response.");
      setView(next);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Repository lifecycle unavailable.");
    } finally {
      setBusy(false);
    }
  }

  async function execute(event) {
    event.preventDefault();
    if (!current || !(canWrite || (fleetGeneration && ["pause","resume"].includes(confirmAction))) || !confirmAction || busy) return;
    const token = tokenRef.current?.value || "";
    if (tokenRef.current) tokenRef.current.value = "";
    const trimmed = reason.trim();
    if (!trimmed && confirmAction!=="verify-removal") {
      setMessage("An audit reason is required.");
      return;
    }
    setBusy(true);
    setMessage("");
    const controller = new AbortController();
    const deadline = setTimeout(()=>controller.abort(),15000);
    const poolRecipeID=view.stock_handoff?.pool_recipe_id;
    const options = {signal:controller.signal,poolRecipeID};
    try {
      if (fleetGeneration && ["pause","resume"].includes(confirmAction)) {
        const operationId = newFleetOperationID();
        rememberPolicyRequest(operationId,"fleet-repository");
        setPendingReceipt(operationId);
        const repository_change = {action:confirmAction, repository_id:view.repository_id, revision:view.policy_revision, reason:trimmed};
        await saveFleetChange(token,fleetGeneration,{repository_change},{operationId,...options});
        rememberPolicyRequest("","fleet-repository");
        setPendingReceipt("");
        setMessage(confirmAction==="pause" ? "New repository placements paused. Existing runners and charges are retained." : "Saved runner limits restored.");
      } else if (confirmAction === "pause") {
        await pauseRepositoryClaims(token, { revision: view.policy_revision, repository_id: view.repository_id, reason: trimmed }, options);
        setMessage("New controller claims are paused. Existing runners remain charged and may still accept jobs until drained in GARM.");
      } else if (confirmAction === "resume") {
        await resumeRepositoryClaims(token, { revision: view.policy_revision, repository_id: view.repository_id, reason: trimmed }, options);
        setMessage("Saved runner and idle limits restored. New work can be placed when admission and host capacity allow.");
      } else if (confirmAction === "unlink") {
        await unlinkRepository(token, { revision: view.policy_revision, repository_id: view.repository_id, reason: trimmed }, options);
        setMessage("Repository unlinked from controller policy. Audit history preserved; GARM registration and GitHub repository were not touched.");
      } else if (confirmAction === "withdraw-stage") {
        await unlinkRepository(token, {revision:view.policy_revision,repository_id:view.repository_id,reason:trimmed,
          dormant_revision:view.stock_handoff.dormant_revision,...(poolRecipeID ? {pool_id:view.stock_handoff.pool_id,pool_recipe_id:poolRecipeID}: {})},options);
        setMessage("Inactive pool link withdrawn. Native GARM registration remains available for manual removal.");
      } else if (confirmAction === "stage-link") {
        await applyStockRepositoryLifecycle(token,"link-policy",{revision:view.policy_revision,repository_id:view.repository_id,
          pool_id:view.stock_handoff.pool_id,host_id:view.stock_handoff.host_id,pool_recipe_id:poolRecipeID,reason:trimmed,stage_only:true},options);
        setMessage("The disabled pool and host are linked as inactive intent.");
      } else if (confirmAction === "prepare-route") {
        await applyStockRepositoryLifecycle(token,"link-policy",{revision:view.policy_revision,repository_id:view.repository_id,
          pool_id:view.stock_handoff.pool_id,host_id:view.stock_handoff.host_id,pool_recipe_id:poolRecipeID,reason:trimmed,dormant_revision:view.stock_handoff.dormant_revision,
          new_route_review_sha256:view.stock_handoff.new_route.review_sha256},options);
        setMessage("Pool registered with zero runner limits. Separate writer activation requires its preparation receipt.");
      } else if (confirmAction === "link-policy") {
        await applyStockRepositoryLifecycle(token,confirmAction,{revision:view.policy_revision,repository_id:view.repository_id,
          pool_id:view.stock_handoff.pool_id,reason:trimmed,dormant_revision:view.stock_handoff.dormant_revision},options);
        setMessage("The verified disabled pool is linked in controller policy with zero runner caps.");
      } else if (confirmAction === "verify-removal") {
        const verified=await applyStockRepositoryLifecycle(token,confirmAction,{repository_id:view.repository_id},options);
        setMessage("Native GARM removal verified at "+new Date(verified.observed_at).toLocaleString()+".");
      } else if (confirmAction === "remove") {
        await removeGarmRepository(token, { request_id: crypto.randomUUID(), repository_id: view.repository_id, reason: trimmed }, options);
        setMessage("Upstream GARM repository registration removed via compatible origin protocol. GitHub repository was not deleted.");
      }
      setConfirmAction(null);
      setReason("");
      if (typeof readLifecycle === "function") {
        const refreshed = await readLifecycle(view.repository_id, options);
        if (refreshed?.repository_id!==view.repository_id) throw new Error("Unexpected repository lifecycle response.");
        setView(refreshed);
      }
    } catch (err) {
      setView(null);
      setConfirmAction(null);
      setMessage(err instanceof Error ? err.message : "Refresh repository lifecycle before another action.");
    } finally {
      clearTimeout(deadline);
      setBusy(false);
    }
  }

  return (
    <section className="repository-lifecycle" aria-label="Repository lifecycle and safe removal">
      <h3>{fleetMode ? "Repository placements" : "Repository lifecycle: pause, controller unlink, and GARM removal"}</h3>
      <p className="muted">
        Controller unlink and upstream GARM registration removal are separate explicit actions. The controller never deletes GitHub repositories.
      </p>
      {repositories.length > 0 && (
        <div className="lifecycle-controls">
          <label>
            Repository
            <select value={repoID} disabled={busy} onChange={(e) => { setSelectedID(e.target.value); setView(null); setConfirmAction(null); }}>
              {repositories.map((repo) => (
                <option key={repo.id} value={repo.id}>
                  {repo.owner ? `${repo.owner}/${repo.name}` : repo.id}
                </option>
              ))}
            </select>
          </label>
          <button type="button" className="quiet" disabled={busy || !repoID} onClick={() => inspect(repoID)}>
            {busy ? "Checking…" : "Inspect repository lifecycle"}
          </button>
        </div>
      )}

      {current && (
        <div className="repository-lifecycle-details">
          {view.pool_recipes?.length>1 && <label>Commissioned pool on server
            <select disabled={busy} value={view.stock_handoff?.pool_recipe_id || ""} onChange={event=>inspect(repoID,event.target.value)}>
              {view.pool_recipes.map(r=><option key={r.id} value={r.id}>{r.host}</option>)}
            </select>
          </label>}
          <dl>
            <dt>Repository UUID</dt><dd><code>{view.repository_id}</code></dd>
            <dt>Upstream GARM settings</dt><dd>{view.upstream_owner ? <><code>{view.upstream_owner}/{view.upstream_name}</code> ({view.upstream_enabled_pool_count} enabled pool(s))</> : "Unavailable for this registration"}</dd>
            <dt>Controller policy link</dt><dd>{view.in_broker_policy ? `Linked (max_runners=${view.max_runners}, ${view.pools.length} pool(s), claims ${view.claims_paused ? "paused" : "active"})` : "Not linked in controller policy"}</dd>
            <dt>Active charges &amp; inventory</dt><dd>{view.active_reservations} active reservation(s), {view.unknown_reservations} unknown/failed, {view.inventory_count} observed inventory item(s){view.preparations>0&&`, ${view.preparations} charged preparation(s)`}{view.unused_grants>0&&`, ${view.unused_grants} charged unused grant(s)`}</dd>
            <dt>Server group references</dt><dd>{view.groups.length > 0 ? <code>{view.groups.join(", ")}</code> : "None"}</dd>
            <dt>GitHub repository safety</dt><dd>GitHub repositories are never deleted by this controller.</dd>
          </dl>

          {view.stock_handoff && <p>
            {view.stock_handoff.status==="verified_native_removal" ? `Last verified native removal ${new Date(view.stock_handoff.observed_at).toLocaleString()}.` :
              view.stock_handoff.status==="linked_verified_native_registration" ? "The manual link and native registration are verified." :
              "Current native registration is unverified. Review the handoff in Add Server."}
          </p>}
          {view.stock_handoff?.pool_id && !view.pools.includes(view.stock_handoff.pool_id) && !view.stock_handoff.prepared_route && <p>{view.stock_handoff.dormant_revision ? "Recorded inactive pool" : "Verified disabled pool"} <code>{view.stock_handoff.pool_id}</code> using {view.stock_handoff.provider}.
            {view.stock_handoff.host_id && <> Assigned host <code>{view.stock_handoff.host_id}</code>.</>}
            {!view.stock_handoff.policy_link_ready && <> Capacity policy requires a reviewed ledger assignment and immutable runner-size mapping.</>}
          </p>}
          {canWrite && view.stock_handoff?.dormant_link_ready && !view.stock_handoff?.policy_link_ready && (
            <button type="button" className="quiet" disabled={busy} onClick={()=>setConfirmAction("stage-link")}>Record inactive pool link</button>
          )}
          {canWrite && view.stock_handoff?.dormant_revision > 0 && (
            <button type="button" className="quiet" disabled={busy} onClick={()=>setConfirmAction("withdraw-stage")}>Withdraw inactive pool link</button>
          )}
          {canWrite && view.stock_handoff?.new_route && <button type="button" disabled={busy} onClick={()=>setConfirmAction("prepare-route")}>Prepare new pool for writer activation</button>}
          {view.stock_handoff?.prepared_route && <p>Writer activation receipt {view.stock_handoff.prepared_route.sequence} for pool <code>{view.stock_handoff.prepared_route.pool_id}</code>. Keep this native GARM pool disabled until the active writer authorizes first-generation capacity.</p>}
          {canWrite && view.stock_handoff?.policy_link_ready && !view.in_broker_policy && (
            <button type="button" className="quiet" disabled={busy} onClick={()=>setConfirmAction("link-policy")}>Link verified pool to capacity policy</button>
          )}
          {canChangeClaims && view.in_broker_policy && !view.claims_paused && (
            <button type="button" className="quiet" disabled={busy} onClick={() => setConfirmAction("pause")}>
              Pause new repository placements
            </button>
          )}

          {view.in_broker_policy && (
            <div>
              {canChangeClaims && view.claims_paused && view.resume_limits && <button type="button" className="quiet" disabled={busy} onClick={() => setConfirmAction("resume")}>Resume repository placements</button>}
              {canChangeClaims && view.claims_paused && !view.resume_limits && <p>To start placements, review the repository and pool limits in <a href="#broker-policy">scaling policy</a>.</p>}
              {view.claims_paused && <p>Drain existing runners through the authorized native GARM workflow. Watch active jobs and reconcile charged resources before unlinking.</p>}
              {fleetMode ? <p>To retire this commissioned scope from controller placement, pause claims, drain and retire its runners in native GARM, wait for zero retained charges and released lanes, then use <a href="#garm-management">Commissioned pools → Review drain &amp; detach</a>. Native GARM unregistration remains operator-owned.</p> : <p>{view.unlink_notice}</p>}
              {view.unlink_blockers?.length > 0 ? (
                <div>
                  <p>Controller unlink is blocked:</p>
                  <ul>{view.unlink_blockers.map((b) => <li key={b}>{b}</li>)}</ul>
                </div>
              ) : canWrite && (
                <button type="button" className="quiet" disabled={busy} onClick={() => setConfirmAction("unlink")}>
                  Unlink repository from controller
                </button>
              )}
            </div>
          )}

          {!fleetMode && <div aria-label="Upstream GARM registration removal">
            <h4>Upstream GARM registration removal (separate from controller unlink)</h4>
            <p>{view.garm_removal_guidance}</p>
            {view.garm_removal_supported ? (
              <button type="button" className="quiet" disabled={busy || !canWrite || view.in_broker_policy || !view.unlink_recorded} onClick={() => setConfirmAction("remove")}>
                {view.in_broker_policy ? "Unlink from controller before removing GARM registration" : "Remove upstream GARM registration"}
              </button>
            ) : <>
              <p>Stock GARM v0.2.2 manual administration required. After pausing and draining, unlink in the controller and remove the exact registration in native GARM. Native GARM requires removal of its pools and scalesets before unregistering.</p>
              {canWrite && view.stock_handoff && !view.stock_handoff.pool_recipe_id && !view.in_broker_policy && !view.stock_handoff.dormant_revision && <button type="button" disabled={busy}
                onClick={()=>setConfirmAction("verify-removal")}>Verify native GARM removal</button>}
            </>}
          </div>}

          {canChangeClaims && confirmAction && (
            <form onSubmit={execute} aria-label="Confirm repository lifecycle action">
              <h4>
                {confirmAction === "pause"
                  ? "Confirm pause / drain controller claims"
                  : confirmAction === "resume" ? "Restore saved runner limits"
                  : confirmAction === "unlink"
                    ? "Confirm controller-only unlink (GARM & GitHub untouched)"
                    : confirmAction === "verify-removal" ? "Check native GARM removal readback"
                    : confirmAction === "prepare-route" ? "Register this disabled pool with zero runner limits"
                    : confirmAction === "stage-link" ? "Confirm inactive pool and host link"
                    : confirmAction === "withdraw-stage" ? "Confirm withdrawal of the inactive pool link"
                    : confirmAction === "link-policy" ? "Confirm verified policy link with zero caps"
                    : "Confirm upstream GARM registration removal (GitHub repository untouched)"}
              </h4>
              {["stage-link","withdraw-stage"].includes(confirmAction) && <p>Host <code>{view.stock_handoff.host_id}</code> · pool <code>{view.stock_handoff.pool_id}</code> · repository <code>{view.repository_id}</code>.</p>}
              {confirmAction==="prepare-route" && <div>
                <p>Host <code>{view.stock_handoff.host_id}</code> · pool <code>{view.stock_handoff.pool_id}</code> · stock template {view.stock_handoff.new_route.template_id}.</p>
                <p>Original stage <code>{view.stock_handoff.new_route.stage_id}</code> · registration <code>{view.stock_handoff.new_route.registration_id}</code>.</p>
                <p>Pool ceiling after separate activation: {view.stock_handoff.new_route.budget.cpu_millis} CPU millis, {view.stock_handoff.new_route.budget.ram_mib} MiB RAM, {view.stock_handoff.new_route.budget.disk_mib || "unbudgeted"} MiB disk, {view.stock_handoff.new_route.budget.runners} runners. Initial repository and pool runner limits are zero.</p>
              </div>}
              {confirmAction === "resume" && view.resume_limits && <div>
                <p>Repository maximum after resume: {view.resume_limits.max_runners} runners.</p>
                <ul>{view.resume_limits.pools.map(pool => <li key={pool.id}><code>{pool.id}</code> · {pool.max_runners} maximum · {pool.warm_idle} minimum idle · {pool.min_prepared ?? 0} minimum prepared</li>)}</ul>
              </div>}
              {confirmAction!=="verify-removal" && <label>
                Audit reason
                <input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={256} required placeholder="No credentials or sensitive data" />
              </label>}
              <label>
                Management write token
                <input ref={tokenRef} type="password" autoComplete="off" spellCheck={false} required disabled={busy} />
              </label>
              <button type="submit" className="primary" disabled={busy}>
                {busy ? "Applying…" : "Apply reviewed action"}
              </button>
              <button type="button" className="quiet" disabled={busy} onClick={() => setConfirmAction(null)}>
                Cancel
              </button>
            </form>
          )}
        </div>
      )}
      {message && <p role="status">{message}</p>}
      {fleetGeneration && <PolicyReceipt pending={pendingReceipt} generation={fleetGeneration} kind="mutate_repository_claims" onConfirmed={id=>{
        if (pendingReceipt===id) rememberPolicyRequest("","fleet-repository");
      }}/>}
    </section>
  );
}

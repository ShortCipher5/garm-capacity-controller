import React, {useEffect,useRef,useState} from "react";
import {submitRepositoryEnrollment} from "./repository-enrollment-client.js";
export function RepositoryCandidates({read, registrationAvailable=false}) {
  const [registration,setRegistration]=useState(null), [result,setResult]=useState(null);
  const [promotion,setPromotion]=useState(null), [stageStatus,setStageStatus]=useState(null);
  const tokenInput=useRef(null);
  const clearRegistration=()=>{setRegistration(null);setResult(null);setPromotion(null);setStageStatus(null);if(tokenInput.current)tokenInput.current.value="";};
  const [rows,setRows]=useState(null), [selected,setSelected]=useState(""), [message,setMessage]=useState("");
  const [review,setReview]=useState(null), [busy,setBusy]=useState(false), live=useRef(null);
  useEffect(()=>{setRows(null);setReview(null);setSelected("");setMessage("");setBusy(false);clearRegistration();return ()=>{live.current?.abort();live.current=null;};},[read,registrationAvailable]);
  async function load(id) {
    if(live.current || typeof read!=="function")return;
    const ctrl=new AbortController();live.current=ctrl;setBusy(true);setMessage("");setReview(null);
    clearRegistration();
    if (!id) {setSelected("");setRows(null);}
    try {
      const result=await read({signal:ctrl.signal,...(id?{reviewID:id}:{})});
      if(!ctrl.signal.aborted){if(id)setReview(result);else setRows(result);}
    } catch {if(!ctrl.signal.aborted)setMessage(id?"Could not verify this repository. Refresh discovery and check the current GitHub App grant.":"Repository discovery unavailable. Check the installation token, organization scope and GitHub rate limit.");}
    finally {if(live.current===ctrl){live.current=null;setBusy(false);}}
  }
  async function change(action) {
    if(live.current || !registrationAvailable || !selected || !review || review.archived || review.disabled || action!=="review"&&!registration)return;
    const token=tokenInput.current?.value;
    if(tokenInput.current)tokenInput.current.value="";
    const ctrl=new AbortController();live.current=ctrl;setBusy(true);setMessage("");
    try {
      const next=await submitRepositoryEnrollment(token,{action,github_id:selected,revision:registration?.revision,promotion_revision:promotion?.promotion_revision,budget_policy_revision:registration?.budget_policy_revision},{signal:ctrl.signal});
      if(ctrl.signal.aborted)return;
      if(action==="review") {
        if(next.github_owner_id!==review.github_owner_id||next.owner!==review.owner||next.name!==review.name)throw new Error("Repository changed; refresh discovery and review again.");
        setRegistration(next);setResult(null);setPromotion(null);setStageStatus(null);
      } else if(action==="inspect_stage"||action==="review_promotion"||action==="promote"){
        if(!result?.pool_staged||next.repository_id!==result.repository_id||next.pool_id!==result.pool_id||next.group_id!==result.group_id)throw new Error("Promotion returned a different target. Refresh enrollment.");
        if(action==="inspect_stage"){setStageStatus(next);setPromotion(null);}else{setPromotion(next);setStageStatus(null);}
      } else {
        if(result?.registered&&next.repository_id!==result.repository_id||result?.pool_staged&&next.pool_id!==result.pool_id||
           next.pool_staged&&(next.group_id!==registration?.group_id||
           !!next.existing_pool!==!!registration?.existing_pool_id||
           next.existing_pool&&next.pool_id!==registration?.existing_pool_id))throw new Error("Recorded repository, pool, or group did not match the reviewed target.");
        setResult(next);
      }
    } catch(e) { if(!ctrl.signal.aborted){setPromotion(null);setMessage(e.message);} }
    finally {if(live.current===ctrl){live.current=null;setBusy(false);}}
  }
  const readiness=registration?.registration_readiness;
  const readinessMessage={
    ready:"GARM preflight passed. The private hook secret is readable; delivery still needs verification.",
    recorded:"Recorded registration and exact GARM UUID verified. No new registration is needed.",
    reconcile:"A prior outcome or journal hold needs reconciliation before another write.",
    existing_unconfirmed:"No authoritative registration receipt for this existing pool. Matching names cannot link it.",
    duplicate:"GARM returned a matching row without an authoritative registration receipt. No registration will be attempted.",
    garm_unavailable:"GARM preflight failed. Verify the controller version, App credential and access to the repository API.",
    webhook_secret_unavailable:"The private webhook secret is unavailable. Correct its owner-only file before registration."
  }[readiness];
  const item=rows?.find(r=>r.github_id===selected);
  return <section className="card" aria-label="GitHub repository onboarding"><h3>Link a GitHub repository</h3>
    <p>Discover repositories visible to the configured GitHub App. This step does not register repositories, create webhooks or allocate runners.</p>
    <button type="button" disabled={busy||!read} onClick={()=>load()}>{busy?"Reading installation…":"Discover GitHub repositories"}</button>
    {message && <p role="status">{message}</p>}
    {rows && (rows.length ? <label>GitHub repository<select disabled={busy} value={selected} onChange={e=>{setSelected(e.target.value);setReview(null);setMessage("");clearRegistration();}}><option value="">Choose a repository</option>{rows.map(r=><option key={r.github_id} value={r.github_id}>{r.owner}/{r.name}</option>)}</select></label>
    : <p>No matching repositories returned. Check repository access in the existing GitHub App installation.</p>)}
    {item && <div aria-label="Repository registration review"><h4>{review?review.owner:item.owner}/{review?review.name:item.name}</h4><p>Immutable GitHub repository ID: {item.github_id}</p>
      <button type="button" disabled={busy} onClick={()=>load(item.github_id)}>Verify current repository access</button>
      {review && <p role="status">Verified repository and owner ID {review.github_owner_id}. {review.archived||review.disabled?"Repository is archived or disabled. Do not stage a runner pool.":"Repository is not archived or disabled. Webhook and GARM write permissions are not verified."}</p>}
      {registrationAvailable && review && !review.archived && !review.disabled ? <>
        <p>The deployment must already have the approved GitHub App webhook and runner credentials. This action does not create a webhook or activate placement.</p>
        <label>Separate management token <input type="password" autoComplete="off" ref={tokenInput}/></label>
        <button type="button" disabled={busy} onClick={()=>change("review")}>Review GARM registration</button>
        {registration && <>
          <p>Reviewed target: {registration.owner}/{registration.name} ({registration.github_id}).</p>
          {registration.existing_pool_id && <p>Approved existing disabled pool: {registration.existing_pool_id}. Staging will not create or change it.</p>}
          {readinessMessage && <p role="status">{readinessMessage}</p>}
          {!registration.existing_pool_id && (!readiness||readiness==="ready")&& <button type="button" disabled={busy||!!result} onClick={()=>change("register")}>Confirm stock GARM registration</button>}
          {(!readiness||readiness==="recorded"||readiness==="reconcile") && <button type="button" disabled={busy||!!result} onClick={()=>change("recover")}>{registration.existing_pool_id?"Verify recorded GARM registration":"Reconcile recorded registration"}</button>}
        </>}
        {result && <p role="status">Registered in GARM as {result.repository_id}. {result.pool_staged ? `${result.existing_pool ? "Existing disabled pool" : "Disabled pool"}: ${result.pool_id}.` : "No pool staged."} {promotion?.budget_attached?"Group membership recorded.":result.budget_staged?"Budget membership staged. Live policy unchanged.":"No budget membership staged in this review."} GitHub identity was checked separately. No runners activated.</p>}
        {result && registration?.pool_staging_available && !result.pool_staged && <button type="button" disabled={busy} onClick={()=>change("stage")}>{registration.existing_pool_id?"Stage approved existing pool":"Stage disabled pool"}</button>}
        {result?.pool_staged && !result.budget_staged && <button type="button" disabled={busy} onClick={()=>change("attach")}>Stage group membership {result.group_id}</button>}
        {result?.pool_staged && <button type="button" disabled={busy} onClick={()=>change("inspect_stage")}>Check saved stage and current membership</button>}
        {stageStatus && <p role="status">Staged at policy revision {stageStatus.staged_policy_revision}; current revision {stageStatus.budget_policy_revision}. {stageStatus.policy_member?"This pool and repository are in the group.":"No effective repository membership in this group."} {stageStatus.promotion_adapter_available?"":"No qualified promotion adapter is installed."} The pool is disabled.</p>}
        {result?.pool_staged && (!stageStatus || stageStatus.promotion_adapter_available) && !promotion?.budget_attached && <button type="button" disabled={busy} onClick={()=>change("review_promotion")}>{stageStatus?.policy_member?"Review saved membership receipt":"Review previously staged membership for promotion"}</button>}
        {promotion && !promotion.budget_attached && <p>Reviewed group {promotion.group_id}, policy revision {promotion.budget_policy_revision}. Maximum {promotion.max_runners} runners, weight 1, no warm idle. Pool remains disabled. <button type="button" disabled={busy} onClick={()=>change("promote")}>{promotion.recovered_membership?"Resume pending enable journal without changing membership":"Confirm group membership"}</button></p>}
      </> : <p>Discovery only. GARM registration, pool attachment and live scaling are not enabled here.</p>}</div>}
  </section>;
}

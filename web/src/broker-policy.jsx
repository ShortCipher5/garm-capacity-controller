import {TargetEditor} from "./queue-targets.jsx";
import {PlacementModel} from "./placement-model.jsx";
import {ReviewReturn} from "./workflow-review.jsx";
import {checkListing,checkRegistration} from "./repository-journey.js";
import {PolicyReceipt,pendingPolicyRequest,rememberPolicyRequest,newFleetOperationID} from "./policy-receipt.jsx";
import {PrivatePlan} from "./private-plan.jsx";
import {GroupDefaults,PolicyHealth,MembershipReview} from "./broker-policy-assistance.jsx";
import {canRestore,policyReadback} from "./broker-policy-assistance.js";
import {Scenario,Rebase} from "./policy-scenario.jsx";
import {RegisteredPools} from "./registered-pools.jsx";
import {ServerGroups} from './server-groups.jsx';
import {AllocatorPlan} from "./allocator-plan.jsx";
import {warmIdleDraftTotal} from './broker-policy-review.js';
import {BrokerPolicyReview} from './broker-policy-review.jsx';
import {BrokerStatus} from "./broker-status.jsx";
import {useRepositorySelection} from "./repository-selection.jsx";
import React, { useEffect, useRef, useState } from 'react';
import { PolicyConflict, saveBrokerPolicy, validateBrokerSaveInput, validateBrokerPolicy } from './broker-policy-client.js';
export function BrokerPolicy({ readCatalog, scenario, fleetGeneration, fleetConsole, verifiedNativeLinks, readPolicy, readPlan, readGarm }) {
  const {plan} = useRepositorySelection();
  const selection=useRef(plan);selection.current=plan;
  const commissioned = Boolean(fleetConsole || fleetGeneration);
  const fixedAssignments=commissioned || verifiedNativeLinks;
  const [comparisonStale,setComparisonStale]=useState(false), [savedPolicy,setSavedPolicy]=useState(null);
  const [view,setView]=useState(null), [message,setMessage]=useState(''), [busy,setBusy]=useState(false), [blocked,setBlocked]=useState(true);
  const [assigned,setAssigned]=useState([]);
  const [current,setCurrent]=useState(null);
  const [conflict,setConflict]=useState(false);
  const [checking,setChecking]=useState(false);
  const scope="fleet-broker-"+fleetGeneration;
  const [receipt,setReceipt]=useState(()=>fleetGeneration?pendingPolicyRequest(scope):"");
  useEffect(()=>setReceipt(fleetGeneration?pendingPolicyRequest(scope):""),[scope]);
  const [uncertain,setUncertain]=useState("");
  const latest=useRef(null);
  latest.current=view;
  const dirty=view&&JSON.stringify(view.policy)!==JSON.stringify(savedPolicy);
  let resumable=dirty;
  if(dirty)try{validateBrokerPolicy(view.policy);}catch{resumable=false;}
  useEffect(()=>{
    if(!dirty)return;
    const warn=e=>{e.preventDefault();e.returnValue=true;};
    window.addEventListener("beforeunload",warn);
    return ()=>window.removeEventListener("beforeunload",warn);
  },[dirty]);
  const retained=assigned.filter(a=>view?.policy.groups?.some(g=>g.id===a.group&&g.pools.includes(a.pool)));
  const staleLinks=retained.filter(a=>!plan.includes(a.origin)||!view.policy.repositories.some(r=>r.id===a.origin.registration&&r.pools.some(p=>p.id===a.pool)));
  const reviewPanel=useRef(null);
  async function compare(openReview=false){
    if(active.current||checking||(blocked&&!conflict))return;
    setChecking(true);setCurrent(null);
    try{
      const next=await readPolicy();
      if(!alive.current)return;
      if(next.policy.revision!==savedPolicy.revision){
        setConflict(false);setBlocked(true);setComparisonStale(true);setCurrent(next);
        if(token.current)token.current.value="";
      }else if(conflict)setMessage("Conflict still unresolved. Check the latest revision before another edit.");
      else {
        setComparisonStale(false);
        setMessage("Saved revision still matches. Check the scenario and review changes.");
        if(openReview===true){
          const panel=reviewPanel.current?.querySelector("details");
          if(panel){panel.open=true;panel.querySelector("summary")?.focus();}
        }
      }
    }catch{setMessage("Unable to check revision. Keep this draft and retry.");}
    finally{if(alive.current)setChecking(false);}
  }
  const active=useRef(null), alive=useRef(true), token=useRef(null);
  useEffect(()=>{alive.current=true;return()=>{alive.current=false;active.current?.abort();if(token.current)token.current.value='';};},[]);
  async function load(){
    if(active.current || !readPolicy)return;
    const controller=new AbortController();active.current=controller;setBusy(true);setConflict(false);setCurrent(null);setBlocked(true);setComparisonStale(true);setMessage('');
    try { const next=await readPolicy();if(alive.current&&!controller.signal.aborted){setUncertain("");setAssigned([]);setCurrent(null);setSavedPolicy(next.policy);setView(next);setComparisonStale(false);setBlocked(false);} }
    catch(e){if(alive.current){setConflict(e instanceof PolicyConflict);setMessage(e.message);setComparisonStale(true);}}
    finally{active.current=null;if(alive.current)setBusy(false);}
  }
  useEffect(()=>{void load();},[]);
  const edit=(fn)=>{setMessage('');setView(v=>({...v,policy:{...v.policy,repositories:fn(v.policy.repositories)}}));};
  const repo=(i,k,value)=>edit(rows=>rows.map((r,j)=>j===i?{...r,[k]:value}:r));
  const pool=(i,j,k,value)=>edit(rows=>rows.map((r,x)=>x===i?{...r,pools:r.pools.map((p,y)=>y===j?{...p,[k]:value}:p)}:r));
  async function recover(item){
    if(!alive.current||active.current||checking||latest.current!==view)return "Policy busy or changed. Check the current draft first.";
    if(item&&(dirty||uncertain))return "Save or resolve the open draft first. Reload explicitly before replacing it.";
    if(item&&(item.generation!==(fleetGeneration??null)||item.fixed!==Boolean(fixedAssignments)))return "Writer generation or role changed. Review the original site and draft separately.";
    if(token.current)token.current.value="";
    const controller=new AbortController();
    active.current=controller;
    setBusy(true);setCurrent(null);
    try{
      const next=await readPolicy();
      if(!alive.current||controller.signal.aborted||latest.current!==view)return "View changed. Check the original operation.";
      const base=item?.base||savedPolicy, draft=item?.draft||view.policy;
      const outcome=policyReadback(base,draft,next.policy);
      setAssigned([]);setConflict(false);setUncertain("");
      if(outcome==="matches"){
        setView(next);setSavedPolicy(next.policy);setBlocked(false);setComparisonStale(false);
        return "Saved revision matches the draft. Check the original audit receipt to confirm authorship. No repeat was sent.";
      }
      if(item&&canRestore(base,draft,next.policy)){
        setSavedPolicy(next.policy);setView({...next,policy:draft});setBlocked(false);setComparisonStale(false);
        return "Draft restored against the unchanged revision. Review the comparison before submitting.";
      }
      setSavedPolicy(base);setView({...next,policy:draft});setBlocked(true);setComparisonStale(true);setCurrent(next);
      return outcome==="unchanged"?"Saved policy remains unchanged at this read. Check the original operation before selecting edits. Rebuild membership from fresh links.":"Saved policy differs. Review each edit against the current revision. Membership requires a fresh check.";
    }catch{return "Readback unavailable or incompatible. Keep the original draft and verify the site and policy revision.";}
    finally{if(active.current===controller)active.current=null;if(alive.current)setBusy(false);}
  }
  async function save(e){
    e.preventDefault();if(receipt||active.current||checking||staleLinks.length||blocked||view?.writes_enabled!==true)return;
    const credential = token.current?.value || '';
    // Proven pre-dispatch failures must not discard or lock an editable draft.
    try { validateBrokerSaveInput(credential, view.policy); }
    catch (error) { setMessage(error.message); if (token.current) token.current.value = ''; return; }
    const controller=new AbortController();active.current=controller;setBusy(true);setBlocked(true);setComparisonStale(true);
    const timer=setTimeout(()=>controller.abort(),15000);
    try{
      let next;
      try{next=await readPolicy();}
      catch{
        if(alive.current){setMessage("Could not recheck the saved revision. Draft preserved. Nothing submitted.");setBlocked(false);}
        return;
      }
      if(!alive.current)return;
      if(controller.signal.aborted){
        setBlocked(false);setMessage("Source check timed out. Nothing submitted. Check the revision again.");return;
      }
      if(next.policy.revision!==savedPolicy.revision){
        setCurrent(next);setMessage("Revision changed. Compare the saved ceiling and local edits. Nothing submitted.");return;
      }
      if(!next.writes_enabled){setMessage("Write access changed. Nothing submitted. Keep this draft for review.");return;}
      // A checklist selection cannot authorize a policy change by itself.
      // Re-read App access, native handoff and commissioned mapping before dispatch.
      const checked=new Set();
      for(const {origin,pool} of retained){
        const mapped=next.status?.pools?.some(p=>p.pool===pool&&p.repository===origin.registration&&p.mapping==="recorded");
        let valid=checked.has(origin);
        if(!valid&&mapped&&readCatalog){
          try{ valid=!(await checkListing(origin,readCatalog,controller.signal)) &&
            !!(await checkRegistration(origin,credential,controller.signal)); }catch{valid=false;}
        }
        if(!mapped||!valid||controller.signal.aborted||!alive.current||selection.current!==plan){
          if(alive.current){
            setBlocked(false);
            setMessage("Assignment unverified for "+origin.owner+"/"+origin.name+". Review current selection, registration and pool mapping. Nothing submitted.");
          }
          return;
        }
        checked.add(origin);
      }
      const operationId=fleetGeneration?newFleetOperationID():undefined;
      if(operationId){rememberPolicyRequest(operationId,scope);setReceipt(operationId);}
      await saveBrokerPolicy(credential,view.policy,{signal:controller.signal, fleetGeneration,operationId});
      if(operationId){rememberPolicyRequest("",scope);if(alive.current)setReceipt("");}
      if(alive.current)setMessage('Capacity policy saved. If the managed cap reconciler is enabled, lower positive pool caps may asynchronously reduce GARM maxima. No runner drain or capacity release is implied. Reload before further edits.');}
    catch(e){if(alive.current){
      if(fleetGeneration&&!e.operationId){rememberPolicyRequest("",scope);setReceipt("");}
      setConflict(e instanceof PolicyConflict);setUncertain(e instanceof PolicyConflict?"":e.operationId||"readback");setMessage(e.message);setComparisonStale(true);}}
    finally{clearTimeout(timer);active.current=null;if(token.current)token.current.value='';if(alive.current)setBusy(false);}
  }
  return <section id="broker-policy"><h2>Repository capacity policy</h2><ReviewReturn/><div className="card">
    <p>Saved allocation inputs, not an activation switch. The grant planner consumes saved policy only when its separate runtime prerequisites permit. Saving alone does not enroll pools, reserve capacity, drain runners or change existing charges.</p>
    <p>If the deployment enables managed saved-cap reconciliation, saving a lower positive pool cap may asynchronously lower that GARM pool maximum. It never raises the maximum; zero caps and values below current idle minimums are skipped. <a href="#garm-management">Read actual reconciler status and journal</a> before relying on remote changes. This policy page alone cannot establish whether the service is configured or running.</p>
    <details><summary>Scheduling rules</summary><p>Higher priority repositories receive available capacity first. Jobs waiting 30 minutes take precedence in queue order when they fit. Equal priority uses weighted fair sharing. Equal fairness uses weight 1. Caps are ceilings, not guarantees; zero means no new capacity. Warm idle is a soft spare-runner target per pool. Pool ownership is not yet verified here.</p></details>
    <button type="button" disabled={busy||checking||!readPolicy} onClick={load}>Reload policy (discard edits)</button>
    {message&&<p role="status">{message}</p>}
    {fleetGeneration&&receipt&&<PolicyReceipt pending={receipt} generation={fleetGeneration} kind="replace_broker_policy" onConfirmed={id=>{
      if(id===receipt){setReceipt("");rememberPolicyRequest("",scope);setMessage("Original policy receipt confirmed. Reload and review current settings before another submission.");}
    }}/>}
    {dirty&&!resumable&&<p>Complete valid policy fields before saving a private draft.</p>}
    {view&&<PrivatePlan kind="policy" disabled={busy||checking||!readPolicy} selection={resumable?[{base:savedPolicy,draft:view.policy,generation:fleetGeneration??null,fixed:Boolean(fixedAssignments)}]:[]} onResume={async ([item])=>recover(item)}/>}
    {uncertain&&<div><p>Draft retained. Verify the original operation {uncertain==="readback"?"in audit history":<code>{uncertain}</code>} before any further submission.</p>
      <button type="button" disabled={busy||checking} onClick={async()=>setMessage(await recover(null))}>Check save outcome</button></div>}
    {view&&<MembershipReview view={view} scenario={scenario}/>}
    {view&&<PolicyHealth view={view} scenario={scenario} plan={plan}/>}
    {view&&!blocked&&!busy&&!checking&&<GroupDefaults view={view} onApply={policy=>{
      setMessage("Defaults copied into this draft. Check all affected rows and queue impact before saving.");
      setView({...view,policy});
    }}/>}
    {view&&dirty&&<button type="button" disabled={busy||(blocked&&!conflict)||checking||!readPolicy} onClick={()=>compare()}>Check concurrent edits</button>}
    {current&&<Rebase base={savedPolicy} draft={view.policy} current={current} apply={policy=>{
      setUncertain("");setSavedPolicy(current.policy);setView({...current,policy});setCurrent(null);setComparisonStale(false);setBlocked(false);setMessage("Recheck the updated draft. Nothing submitted.");
    }}/>}
    {view&&<BrokerStatus status={view.status} stale={comparisonStale} />}
    {readPlan && <AllocatorPlan readPlan={readPlan} policyRevision={savedPolicy?.revision} ledgerSequence={view?.status?.sequence} policyStale={comparisonStale} />}
    {view&&<form onSubmit={save}>{!view.writes_enabled&&<p>Read-only mode: explore unsaved changes locally. No save is available. Allocation previews still use saved policy, not this draft.</p>}<p>Last loaded revision {savedPolicy?.revision}{comparisonStale ? ' (not verified as current; reload required)' : ''}</p><fieldset disabled={busy||blocked||checking}>
      <label>Queued job placement
        <select value={view.policy.placement??"default"} onChange={e=>{
          const placement=e.target.value;
          setMessage("");
          setView(v=>({...v,policy:{...v.policy,placement}}));
        }}>
          <option value="default">Default</option>
          <option value="first_compatible">First compatible by server ID</option>
          <option value="best_fit">Best fit · highest resulting utilization</option>
          <option value="balanced">Balance · lowest resulting utilization</option>
          <option value="shortest_completion">Shortest expected completion</option>
          <option value="lowest_cost">Lowest execution cost</option>
          <option value="preserve_sole_fits">Preserve sole fits</option>
        </select>
      </label>
      <TargetEditor policy={view.policy} update={queue_targets=>setView(v=>({...v,policy:{...v.policy,queue_targets}}))}/>
      <PlacementModel policy={view.policy} update={placement_model=>setView(v=>({...v,policy:{...v.policy,placement_model}}))}/>
      <p>Review shadow proposals in observation history. Select Default and save a new revision to revert. Host and pool IDs settle equal scores.</p>
      <p>Preserve sole fits prefers equivalent routes that leave more pools with a host for queued work. Priority, fair share and capacity limits still apply. Fixed-route scenarios cannot compare alternative hosts.</p>
      {commissioned
        ? <p>The active writer uses commissioned repository, pool and server assignments. You can edit priorities, weights, caps, shared group ceilings and per-size limits, and create, edit or remove scaling groups within commissioned groups. Membership changes require fresh inventory and zero retained charges on affected hosts and pools. To enroll an additional server, repository or pool, create a new outer group, or detach a drained scope, open <a href="#garm-management">Repositories → Commissioned pools</a>.</p>
        : verifiedNativeLinks ? <p>Review the native registration in Add Server, then open <a href="#garm-management">Repository lifecycle</a> to link its verified pool.</p> : <RegisteredPools read={readGarm} policy={view.policy} disabled={busy||blocked} onAdd={repositories=>edit(()=>repositories)}/>}
      {view.policy.repositories.map((r,i)=>{const idleTotal=warmIdleDraftTotal(r.pools);const persisted=savedPolicy?.repositories.some(repo=>repo.id===r.id) && view.policy.repositories.findIndex(repo=>repo.id===r.id)===i;return <div className="card" key={i}>
        <h3>Repository row {i + 1}</h3>
        {plan.filter(row=>row.registration===r.id).map(row=><strong key={row.id}>{row.owner}/{row.name} · selected for onboarding</strong>)}
        <label>GARM repository UUID<input required readOnly={fixedAssignments || persisted} value={r.id} onChange={e=>repo(i,'id',e.target.value)}/></label>
        <label>Scheduling priority<input type="number" min="0" max="1000000" required value={r.priority ?? 0} onChange={e=>repo(i,'priority',e.target.value===''?'':Number(e.target.value))}/></label>
        <label>Fairness weight<input type="number" min="1" max="4294967295" required value={r.weight} onChange={e=>repo(i,'weight',e.target.value===''?'':Number(e.target.value))}/></label>
        <label>Repository runner cap<input type="number" min="0" max="1000000" required value={r.max_runners} onChange={e=>repo(i,'max_runners',e.target.value===''?'':Number(e.target.value))}/></label>
        {r.pools.map((p,j)=><div key={j}>
          <h4>Pool row {j + 1}</h4>
          <label>GARM pool UUID<input required readOnly={fixedAssignments} value={p.id} onChange={e=>pool(i,j,'id',e.target.value)}/></label>
          <label>Pool runner cap<input type="number" min="0" max={r.max_runners===''?undefined:r.max_runners} required value={p.max_runners} onChange={e=>pool(i,j,'max_runners',e.target.value===''?'':Number(e.target.value))}/></label>
          {view.workflow_bound_pools?.includes(p.id) && <p>Workflow-bound pool. New runners need an approved queued job. A job-free warm idle target cannot be fulfilled. Effective warm idle is 0. {view.pool_sizes?.[p.id] && <>Commissioned size {view.pool_sizes[p.id]}. </>}{view.concurrent_dir_pools ? "Each independently commissioned pool can hold one live allocation within the shared server budget." : "This server can hold one live allocation across its pools."} {p.warm_idle>0 && <button type="button" onClick={()=>pool(i,j,"warm_idle",0)}>Clear saved warm target</button>}</p>}
          {view.workflow_bound_pools?.includes(p.id) && <>
            <label>Prepared minimum<input type="number" required min="0" max={p.max_runners > 0 ? 1 : 0}
              disabled={!view.preparation_eligible_pools?.includes(p.id) || p.warm_idle !== 0}
              value={p.min_prepared ?? 0} onChange={e=>pool(i,j,'min_prepared',e.target.value===''?'':Number(e.target.value))}/></label>
            {!view.preparation_eligible_pools?.includes(p.id)
              ? <p>Preparation unavailable. This pool requires independent commissioning and an approved preparation signing key.</p>
              : p.warm_idle !== 0 ? <p>Clear the warm idle target before requesting preparation.</p>
              : <p>Choose 0 or 1 unregistered slot within the pool cap. Prepared slots use the full runner budget. Setting zero requests withdrawal. Charges remain until verified removal.</p>}
            {(p.min_prepared > 0 && (!view.preparation_eligible_pools?.includes(p.id) || p.max_runners === 0)) &&
              <button type="button" onClick={()=>pool(i,j,"min_prepared",0)}>Clear prepared minimum</button>}
          </>}
          <label>Warm idle target<input disabled={view.workflow_bound_pools?.includes(p.id)} type="number" min="0" max={p.max_runners===''?undefined:p.max_runners} required value={p.warm_idle} onChange={e=>pool(i,j,'warm_idle',e.target.value===''?'':Number(e.target.value))}/></label>
          <button type="button" disabled={fixedAssignments} onClick={()=>repo(i,'pools',r.pools.filter((_,x)=>x!==j))}>Remove pool from draft policy</button>
        </div>)}
        <p>Draft soft pool idle targets combined: {idleTotal ?? 'not available until pool values are valid'}. This is not a guaranteed repository idle floor.</p>
        <button type="button" disabled={fixedAssignments} onClick={()=>repo(i,'pools',[...r.pools,{id:'',max_runners:0,warm_idle:0}])}>Add pool</button>
        {persisted
          ? <a href="#garm-management">Review repository pause, drain and unlink</a>
          : <button type="button" disabled={fixedAssignments} onClick={()=>edit(rows=>rows.filter((_,j)=>j!==i))}>Remove repository from draft policy</button>}
      </div>;})}
      <button type="button" disabled={fixedAssignments} onClick={()=>edit(rows=>[...rows,{id:'',weight:1,max_runners:0,pools:[]}])}>Add repository</button>
      <ServerGroups onAssigned={added=>setAssigned(prev=>[...prev.filter(a=>!added.some(b=>b.group===a.group&&b.pool===a.pool)),...added])} commissioned={commissioned} view={view} savedPolicy={savedPolicy} stale={comparisonStale} change={groups=>{setMessage('');setView(v=>({...v,policy:{...v.policy,groups}}));}}/>
      {scenario&&<Scenario {...scenario} review={readPolicy?compare:null} checking={checking} base={savedPolicy} draft={view.policy}/>}
      {retained.length>0&&<section><h3>Selected assignments still in this draft</h3>
        {retained.map(a=><p key={a.group+a.pool}>{a.origin.owner}/{a.origin.name} · {a.origin.registration} · {a.pool} → {a.group} · {view.status?.pools?.some(p=>p.repository===a.origin.registration&&p.pool===a.pool&&p.mapping==="recorded")?"Mapping recorded":"Mapping unverified"} · {staleLinks.includes(a)?"Selection changed. Uncheck this pool, verify the link again and explicitly reassign it.":"Matched to current checklist"}</p>)}
        <p>Other membership edits are preserved. Saving rechecks the App and the original native link using the management token. Remove any unexpected pool or verify and explicitly reassign it.</p></section>}
      <div ref={reviewPanel}><BrokerPolicyReview saved={savedPolicy} draft={view.policy} stale={comparisonStale}/></div>
      {view.writes_enabled&&<><label>Separate management token<input type="password" autoComplete="off" ref={token}/></label>
      <button type="submit" disabled={!!receipt||checking||!!staleLinks.length}>Save capacity policy</button></>}
    </fieldset></form>}
  </div></section>;
}

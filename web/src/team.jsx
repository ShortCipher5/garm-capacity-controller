import {writeScope,uncertainWrite} from "./write-recovery.js";
import {supportEvidence,sameTeam} from "./team-support.js";
import {Find} from "./find.jsx";
import {TeamWaiting} from "./diagnosis.jsx";
import Requests from "./requests.jsx";
import React,{useEffect,useRef,useState} from "react";
import {discover,operationID,control,downloadJSON} from "./control.js";

function Grants({policy,review}){
  const [grants,set]=useState(policy.grants);
  return <section>
    <h2>Certificate grants</h2>
    <p>Each leaf can have one role and one resource. Replacing the grant list revokes every omitted leaf and resets all team workflow preferences. Review the complete list, including expiry times.</p>
    {grants.map((g,i)=>{
      const patch=p=>set(grants.map((r,n)=>n===i?{...r,...p}:r));
      const axis=g.role==="server_operator"||g.role==="auditor"&&g.host!==undefined?"host":"repository";
      return <fieldset key={i}><legend>Grant {i+1}</legend>
        <label>Verified client leaf SHA-256<input value={g.leaf_sha256} onChange={e=>patch({leaf_sha256:e.target.value})}/></label>
        <label>Role<select value={g.role} onChange={e=>patch({role:e.target.value,priority_ceiling:undefined,signature_hex:undefined,repository:undefined,host:undefined})}>
          {["repository_admin","server_operator","developer","auditor"].map(r=><option key={r}>{r}</option>)}
        </select></label>
        {g.role==="auditor"&&<label>Scope<select value={axis} onChange={e=>patch({host:undefined,repository:undefined,[e.target.value]:""})}><option>repository</option><option>host</option></select></label>}
        <label>{axis==="host"?"Server ID":"GARM repository UUID"}<input value={g[axis]||""} onChange={e=>patch({[axis]:e.target.value})}/></label>
        <label>Expires at Unix second<input type="number" value={g.expires_unix||""} onChange={e=>patch({expires_unix:Number(e.target.value)})}/></label>
        {g.expires_unix>0&&<p>{new Date(g.expires_unix*1000).toLocaleString()}</p>}
        {g.role==="repository_admin"&&<>
          <label>Optional signed short-window cap<input type="number" min="0" max="1000000" value={g.priority_ceiling||""} onChange={e=>patch({priority_ceiling:Number(e.target.value),signature_hex:""})}/></label>
          {g.priority_ceiling>0&&<label>Operator ceiling signature in hex<input value={g.signature_hex||""} onChange={e=>patch({signature_hex:e.target.value})}/></label>}
        </>}
        <button onClick={()=>set(grants.filter((_,n)=>i!==n))}>Remove grant from draft</button>
      </fieldset>
    })}
    <button disabled={grants.length>=128} onClick={()=>set([...grants,{role:"developer",leaf_sha256:"",repository:"",expires_unix:0}])}>Add grant</button>
    <button onClick={()=>review({policy:{version:1,grants}})}>Review replacement</button>
  </section>
}

function Actions({v,review}){

  if(v.role==="fleet_admin")return <Grants policy={v.policy} review={review}/>;

  if(v.role!=="repository_admin")return null;
  return <section><h2>Repository requests</h2>
    <p>Capacity requests require independent fleet management action. A preferred pool only breaks ties between approved equivalent routes.</p>
    {v.pools.flatMap(p=>p.workflows?.map(workflow=>{
      const chosen=v.mappings.some(m=>m.pool===p.pool&&m.workflow===workflow);
      return <p key={p.pool+workflow}>Workflow {workflow} · {p.pool} <button onClick={()=>review({action:{kind:chosen?"clear":"prefer",pool:p.pool,workflow}})}>{chosen?"Clear preference":"Prefer this pool"}</button></p>
    })||[])}
  </section>
}

function Support({view,send}){
  const [fields,set]=useState({usage:false,holds:true});
  const evidence=supportEvidence(view,fields);
  return <details><summary>Prepare support evidence</summary>
    <p>Only the selected totals are included. Names, addresses, credentials, identifiers and history are excluded. Review the exact fields before sharing.</p>
    <label><input type="checkbox" checked={fields.holds} onChange={e=>set({...fields,holds:e.target.checked})}/>Unresolved or retiring count</label>
    <label><input type="checkbox" checked={fields.usage} onChange={e=>set({...fields,usage:e.target.checked})}/>Charged resources</label>
    <pre>{JSON.stringify(evidence,null,2)}</pre>
    {["Download","Copy"].map(action=><button key={action} disabled={!fields.usage&&!fields.holds}
      onClick={()=>send({fields,evidence,action})}>{action} reviewed totals</button>)}
  </details>
}

export default function Team(){
  const token=useRef(null), pending=useRef(null);
  const [retry,remember]=useState(null);
  const [v,show]=useState(null),[draft,stage]=useState(null),[msg,status]=useState(""),[busy,setBusy]=useState(false);
  const scope=useRef(""), uncertain=useRef(null);
  function reset(){
    scope.current="";
    pending.current?.abort();remember(null);stage(null);show(null);setBusy(false);status("");
  }
  useEffect(()=>{
    const hide=()=>{if(document.hidden){reset();if(token.current)token.current.value=""}};
    document.addEventListener("visibilitychange",hide);
    return ()=>{pending.current?.abort();document.removeEventListener("visibilitychange",hide)};
  },[]);
  useEffect(()=>{
    if(!v)return;
    const timer=setTimeout(()=>{reset();if(token.current)token.current.value="";status("Refresh to confirm current access.")},Math.max(0,Math.min(600000,v.expires_unix?v.expires_unix*1000-Date.now():600000)));
    return ()=>clearTimeout(timer);
  },[v]);
  function revoked(){
    reset();status("Access changed. Read current access again.");
  }
  async function run(body,download=false,support=undefined){
    if(busy)return;
    const c=pending.current=new AbortController();
    if(!body){show(null);stage(null);remember(null)}
    setBusy(true);status("");
    try{
      const cap=!body&&await discover(token.current.value,c.signal,"team");
      if(body?.review)uncertain.current={operation:body.operation,scope:scope.current};
      const result=await control("team",token.current.value,body,c.signal);
      if(c.signal.aborted)return;
      if(!body){
        if(cap.generation!==result.generation||!(Date.now()<Date.parse(cap.valid_until))||
           (result.expires_unix && result.expires_unix*1000<=Date.now())||
           (cap.role==="fleet_operator"?"fleet_admin":cap.role)!==result.role)throw Error();
        const next=writeScope(cap,result);
        if(support && (!sameTeam(v,result)||scope.current!==next||
            JSON.stringify(supportEvidence(result,support.fields))!==JSON.stringify(support.evidence))){
          revoked();return;
        }
        scope.current=next;
        stage(null);show(result);
        status(uncertainWrite(uncertain.current,scope.current,result));
        if(support){
          if(support.action==="Copy")await navigator.clipboard.writeText(JSON.stringify(support.evidence,null,2));
          else downloadJSON("support",support.evidence);
          if(!c.signal.aborted)status("Reviewed totals prepared.");
        }
        if(download)downloadJSON("team-usage",result);
      }else if(!body.review){
        if(!result.review||result.operation!==body.operation)throw Error();
        stage({...body,review:result.review});
      }else{
        if(!result.committed||result.operation!==body.operation)throw Error();
        uncertain.current=null;remember(null);reset();status("Recorded "+result.operation+". Read current access to confirm.");
      }
    }catch(error){
      if(!c.signal.aborted){
        reset();
        if(body?.review&&body.request)remember(body);
        status(body?.review?"Outcome unconfirmed. Check history for "+body.operation+" before any new submission.":error.reason||"Unavailable. Check access, draft, expiry and revision.");
      }
    }finally{if(pending.current===c)setBusy(false)}
  }
  const review=change=>run({operation:operationID(),generation:v.generation,revision:v.revision,policy_revision:v.policy_revision,...change});
  return <main className="card">
    <h1>Team access</h1><a href="/">Return to operator sign-in</a>
    <p>Use your approved client certificate. Only the fleet administrator supplies an additional management token.</p>
    <label>Management token for fleet administrator<input ref={token} type="password" autoComplete="off" onChange={reset}/></label>
    <button disabled={busy} onClick={()=>run()}>Read current access</button>
    <button onClick={()=>{reset();token.current.value=""}}>Disconnect</button>
    <p role="status">{msg}</p>
    {retry&&<button disabled={busy} onClick={()=>run(retry)}>Retry exact reviewed operation</button>}
    {v&&<fieldset disabled={busy}>
      <legend>{v.role} · {v.scope} · revision {v.revision}</legend>
      {v.role!=="fleet_admin"&&!draft&&<Find key={v.generation+v.scope+v.revision} team/>}
      {["developer","repository_admin"].includes(v.role)&&<p><a href="/#workflow-detail" target="_blank" rel="noreferrer">Compare workflow performance</a> · <a href="/#chargeback" target="_blank" rel="noreferrer">Monthly charges</a> · <a href="/#summaries" target="_blank" rel="noreferrer">Scheduled summaries</a></p>}
      <h2>Usage on commissioned pools</h2>
      {v.role!=="fleet_admin"&&<p>Changing fleet limits requires a fleet administrator.</p>}
      {["developer","auditor"].includes(v.role)&&<p>Read-only access. A repository administrator can request capacity. A server operator can request maintenance.</p>}
      {v.pools.some(p=>p.held>0)&&<p>Unresolved or retiring records still consume capacity. Reconciliation must confirm release.</p>}
      <Support view={v} send={s=>run(undefined,false,s)}/>
      <p>{v.charged.runners} charged slots · {v.charged.cpu_millis} mCPU · {v.charged.ram_mib} MiB memory · {v.charged.disk_mib||0} MiB disk</p>
      {v.pools.map(p=><p key={p.pool}>{p.pool} · {p.charged.runners} slots · {p.held} unresolved or retiring records</p>)}
      <button onClick={()=>run(undefined,true)}>Refresh and export scope</button>
      {draft?<section><h2>Review exact change</h2>
        <pre>{JSON.stringify(draft,null,2)}</pre>
        <button onClick={()=>run(draft)}>Confirm reviewed change</button>
        <button onClick={()=>stage(null)}>Discard draft</button>
      </section>:<><TeamWaiting team={v} revoked={revoked}/><Requests v={v} review={review}/><Actions key={v.revision} v={v} review={review}/></>}
      <h2>Recent scope history</h2>
      {v.history.map(r=><details key={r.operation}><summary>{r.at} · {r.action?.kind||r.kind} · {r.scope}</summary><pre>{JSON.stringify(r,null,2)}</pre></details>)}
    </fieldset>}
  </main>
}

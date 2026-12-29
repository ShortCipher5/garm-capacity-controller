import {Impact} from "./impact.jsx";
import React,{useEffect,useRef,useState} from "react";
import {discover,operationID,control,downloadJSON} from "./control.js";

const json=v=>JSON.stringify(v,null,2);
export default function FleetDocument(){
  const [scenario,simulate]=useState("");
  const token=useRef(null),pending=useRef(null);
  const [view,show]=useState(null),[documentText,edit]=useState(""),[plan,review]=useState(null),[message,set]=useState(""),[busy,wait]=useState(false);
  function reset(){
    pending.current?.abort();simulate("");show(null);edit("");review(null);wait(false);set("");
  }
  useEffect(()=>{
    const hide=()=>{if(document.hidden){reset();token.current.value=""}};
    document.addEventListener("visibilitychange",hide);
    return ()=>{pending.current?.abort();document.removeEventListener("visibilitychange",hide)};
  },[]);
  async function run(action,previous){
    if(busy)return;
    const c=pending.current=new AbortController();
    wait(true);set("");
    try{
      const call=body=>control("fleet-document",token.current.value,body,c.signal);
      if(action==="load"){
        const cap=await discover(token.current.value,c.signal,"fleet-document");
        const v=await call();
        if(cap.generation!==v.generation||Date.now()>=Date.parse(cap.valid_until))throw Error();
        if(c.signal.aborted)return;
        show(v);edit(json(v.current));review(null);simulate("");
      }else if(action==="review"){
        review(null);
        const draft={site:view.site,generation:view.generation,revision:view.revision,operation:operationID(),
          ...(previous?{rollback_before:previous}:{document:documentText}),
          ...(scenario.trim()?{scenario:JSON.parse(scenario)}:{})};
        const r=await call(draft);
        if(c.signal.aborted)return;
        if(!r.diff?.review||r.committed||r.operation!==draft.operation)throw Error();
        review({diff:r.diff,impact:r.impact,edit:{...draft,impact:r.diff.impact,review:r.diff.review}});
      }else{
        const id=plan.edit.operation;
        const r=await call(plan.edit);
        if(c.signal.aborted)return;
        if(!r.committed||r.operation!==id||r.diff?.review!==plan.diff.review)throw Error();
        review(null);show(null);edit("");
        const v=await call();
        if(c.signal.aborted)return;
        show(v);edit(json(v.current));
        set(v.history.some(h=>h.operation===id)?"Committed and read back "+id:"Check the operation in writer history before continuing.");
      }
    }catch(error){
      if(!c.signal.aborted){
        const id=plan?.edit.operation;
        review(null);
        if(action==="apply"||action==="load"){show(null);edit("")}
        set(action==="apply"?"Check status for "+id+" before submitting again.":error.reason||"Check identity, exact JSON fields, commissioned resources, limits and the current revision.");
      }
    }finally{if(pending.current===c)wait(false)}
  }
  return <main className="card">
    <h1>Fleet policy as code</h1><a href="/">Return to operator sign-in</a>
    <p>Use the enrolled operator certificate. Keep credentials and custody material out of policy files. Closing or hiding this page clears the draft.</p>
    <label>Management token<input ref={token} type="password" autoComplete="off" onChange={reset}/></label>
    <button disabled={busy} onClick={()=>run("load")}>Read status and reset draft</button>
    <button onClick={()=>{reset();token.current.value=""}}>Disconnect</button>
    <p role="status">{message}</p>
    {view&&<fieldset disabled={busy}>
      <legend>Writer generation {view.generation}</legend>
      <p>Site <code>{view.site}</code> · revision <code>{view.revision}</code></p>
      <p>{view.history.length?"Drift since last apply · "+(view.drift.join(", ")||"none"):"No earlier document"}</p>
      {view.unavailable?.length>0&&<p role="alert">Unavailable consumers · {view.unavailable.join(", ")}</p>}
      <button onClick={()=>downloadJSON("fleet-policy",view.current)}>Export normalized JSON</button>
      <p>This is a complete replacement. Omitting an unused profile deletes it. Previously stopped registrations still require separate activation.</p>
      <label>Desired JSON<textarea rows={20} spellCheck={false} value={documentText} onChange={e=>{review(null);edit(e.target.value)}}/></label>
      <details><summary>Optional simulation · never applied</summary>
       <label>Scenario JSON · profile_by_pool or synthetic jobs<textarea rows={6} value={scenario} onChange={e=>{review(null);simulate(e.target.value)}}/></label>
       <button onClick={()=>{review(null);simulate("")}}>Use recorded demand and enrolled profiles</button>
      </details>
      <button onClick={()=>run("review")}>Validate and compare without saving</button>
      {plan&&<section>
        <h2>{plan.edit.rollback_before?"Forward rollback":"Review changes"}</h2>
        <p>{plan.diff.changes.join(", ")||"Valid · no changes"}</p>
        <details><summary>Current</summary><pre>{json(plan.diff.before)}</pre></details>
        <details open><summary>Proposed</summary><pre>{json(plan.diff.after)}</pre></details>
        <Impact key={plan.edit.operation} v={plan.impact}/>
        <button disabled={!plan.diff.changes.length||!!scenario.trim()||!(Date.parse(plan.impact?.pin.valid_until)>Date.now())} onClick={()=>run("apply")}>Apply reviewed change</button>
        <button onClick={()=>review(null)}>Discard review</button>
      </section>}
      <h2>Applied documents</h2>
      {view.history.map(h=><details key={h.operation}><summary>{h.at} · {h.operation}</summary>
        <p>Approved by {h.actor} · review {h.review}</p>
        <button onClick={()=>run("review",h.operation)}>Preview state before this operation</button>
      </details>)}
    </fieldset>}
  </main>
}

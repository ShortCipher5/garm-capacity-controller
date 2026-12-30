import React,{useState} from "react";
import {downloadJSON} from "./control.js";
import {ageAt,handover,resumeHandover} from "./recovery-handover.js";
import {OperatorConsole} from "./operator-console.jsx";
export default function Recovery(){
  return <OperatorConsole path="runner-recovery" title="Runner recovery">{({enabled,view:v},run)=><>
    <p>{enabled?"Retirement recovery enabled. Each original needs explicit approval.":"Read-only plan. Retirement recovery is disabled."} A timeout, missing observation or failed create leaves capacity charged.</p>
    {v.receipt&&<p role="status">Original operation {v.receipt.revision} recorded as {v.receipt.state}. {v.receipt.result}</p>}
    {v.unmatched>0&&<p role="alert">{v.unmatched} unmatched lane records. Reconcile ownership before starting recovery.</p>}
    <h2>Retained work · {v.total}</h2>
    <Retained v={v} enabled={enabled} run={run}/>
    <button disabled={!v.offset} onClick={()=>run({action:"page",offset:Math.max(0,v.offset-100)})}>Previous</button>
    <button disabled={v.offset+100>=v.total} onClick={()=>run({action:"page",offset:v.offset+100})}>Next</button>
    <h2>Open recovery work · {v.jobs.length}</h2>
    {v.jobs.map(j=><article key={j.intent}>
      <strong>{j.target.host} · {j.state} · attempt {j.attempts} of 5</strong>
      <p>{j.target.charge} · {j.result} {j.next&&"Next check no earlier than "+new Date(j.next).toLocaleString()}</p>
      {["escalated","paused"].includes(j.state)?
        <button disabled={!enabled} onClick={()=>run({action:"resume",allocation:j.target.allocation,review:j.revision})}>Resume with fresh verification</button>:
        <button disabled={!enabled} onClick={()=>run({action:"pause",allocation:j.target.allocation,review:j.revision})}>Pause further attempts</button>}
    </article>)}
    <h2>Recent recovery history</h2>
    {v.history.map(j=><details key={j.revision}><summary>{j.at} · {j.state} · {j.target.host}</summary><pre>{JSON.stringify(j,null,2)}</pre></details>)}
  </>}</OperatorConsole>
}

function Retained(props){
  const [attempt,setAttempt]=useState("");
  return <>
    {attempt&&attempt!==props.v.revision&&<p role="alert">Ledger changed. Previous review order discarded.</p>}
    <Picker key={props.v.revision||props.v.offset} {...props} setAttempt={setAttempt}/>
  </>;
}

function Picker({v,enabled,run,setAttempt}){
  const [order,setOrder]=useState([]),[record,setRecord]=useState(null),[notice,setNotice]=useState("");
  const rank=fact=>order.indexOf(fact?.reference)<0?Infinity:order.indexOf(fact.reference);
  const rows=v.candidates.map((r,i)=>({r,fact:v.evidence?.[i]}));
  rows.sort((a,b)=>rank(a.fact)-rank(b.fact));
  async function load(event){
    const file=event.target.files[0];
    setRecord(null);setNotice("");
    if(!file)return;
    try{
      if(file.size>16384)throw Error();
      const parsed=JSON.parse(await file.text());
      resumeHandover(v,parsed);
      setRecord(parsed);
    }catch{setNotice("Invalid or stale handover. Check the page and current ledger.");}
  }
  async function resume(){
    setAttempt(v.revision);
    const fresh=await run({action:"page",offset:v.offset});
    try{
      setOrder(resumeHandover(fresh.view,record));
      setNotice("Review order restored from current writer evidence.");
    }catch{setNotice("Handover rejected. Ledger movement requires a new review.");}
  }
  return <>
    {v.revision&&<>
      <h3>Shift handover</h3>
      <p>Choose unresolved items on this page in review order. The file contains opaque references only. It grants no authority. Recheck against the writer before use.</p>
      <button disabled={!order.length} onClick={()=>downloadJSON("recovery-handover",handover(v,order))}>Save review order ({order.length})</button>
      <label>Handover file<input type="file" accept=".json" onChange={load}/></label>
      <button disabled={!record} onClick={resume}>Recheck and restore order</button>
      <p role="status">{notice}</p>
    </>}
    {rows.map(({r,fact})=><details key={r.kind+r.charge}>
      <summary>{r.host} · {r.kind} · {r.stage} · {r.owner}</summary>
      {fact ? <>
        <p>Obligation age {ageAt(v.observed_at,fact.obligation_since)} at snapshot. Evidence requested from {fact.authority}. {fact.request}</p>
        <p>Inventory age {ageAt(v.observed_at,fact.inventory_observed_at)} · {fact.inventory_status.replaceAll("_"," ")}. {fact.inventory_request}</p>
        <button onClick={()=>setOrder(order.includes(fact.reference)?order.filter(id=>id!==fact.reference):[...order,fact.reference])}>
          {order.includes(fact.reference)?"Remove from handover":"Add to handover"}
        </button>
      </> : <p>{r.reason}</p>}<p>Pool {r.pool} · charge {r.charge}</p>
      {r.request&&<p>Original request {r.request} · {r.original||"original unverified"}</p>}
      {r.review&&!v.jobs.some(j=>j.target.allocation===r.allocation)?
        <button disabled={!enabled||v.unmatched>0} onClick={()=>run({action:"start",allocation:r.allocation,review:r.review})}>Authorize original owner to finish retirement</button>
        :<p>Check the journal. No new lifecycle action available here.</p>}
    </details>)}
  </>;
}

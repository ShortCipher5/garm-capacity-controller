import React,{useEffect,useState} from "react";
import {OperatorConsole} from "./operator-console.jsx";

function Investigation({v,run}){
 const [selection,select]=useState("operation"),[target,set]=useState(""),[hours,span]=useState(1),[end,through]=useState("");
 const p=v.preview,m=p?.manifest;
 const [expired,expire]=useState(false);
 useEffect(()=>{
  expire(false);
  if(!m)return;
  const t=setTimeout(()=>expire(true),Math.max(0,m.preview_until_ms-Date.now()));
  return ()=>clearTimeout(t);
 },[m]);
 const at=end?Date.parse(end):Date.now();
 const valid=selection==="incident"?Number.isSafeInteger(Number(target))&&Number(target)>0:
   selection==="operation"?/^[a-f0-9]{64}$/.test(target):selection==="window"||target.trim().length>0;
 async function save(){
  const r=await run({action:"export",review:p.review});
  const content=r?.view?.download;
  if(!content||new Blob([content]).size!==p.size||document.hidden)return;
  const url=URL.createObjectURL(new Blob([content],{type:"application/json"}));
  const a=document.createElement("a");a.href=url;a.download="fleet-diagnostic.json";a.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
 }
 return <>
  <p>Private review only. The file omits names, raw identifiers, secrets, free-form notes and logs. Timing, resource totals and policy revisions can still identify an investigation. Verify the intended recipient independently.</p>
  {p?<section><h2>Preview · {m.selection}</h2>
   <p>{m.role} · {new Date(m.from_ms).toISOString()} to {new Date(m.through_ms).toISOString()}</p>
   <p>{p.size} bytes · {p.events} ordered events · {p.checks} readiness and capability checks · {p.workers} workers · current charges · policy revision {m.policy_revision}</p>
   <p>Collected {new Date(m.collected_ms).toLocaleString()} · expires {new Date(m.preview_until_ms).toLocaleString()}</p>
   <p>Omissions and limits · {p.omissions.join(", ")}</p>
   <p>Manifest SHA-256 <code>{p.checksum}</code></p>
   <button disabled={expired} onClick={save}>{expired?"Preview expired":"Record export and download locally"}</button>
   <button onClick={()=>run()}>Discard preview</button>
  </section>:<>
   {v.download&&<p>Export recorded. Confirm the local file before sharing.</p>}
   <label>Investigate<select value={selection} onChange={e=>{select(e.target.value);set("")}}>
    {["operation","incident","host","window"].map(x=><option key={x}>{x}</option>)}</select></label>
   {selection!=="window"&&<label>{{incident:"Incident number",operation:"Request digest from the timeline",host:"Exact host ID"}[selection]}<input autoComplete="off" maxLength={128} value={target} onChange={e=>set(e.target.value)}/></label>}
   <label>End in local time, blank for now<input type="datetime-local" value={end} onChange={e=>through(e.target.value)}/></label>
   <label>Look back in hours<input type="number" min="1" max="24" value={hours} onChange={e=>span(Number(e.target.value))}/></label>
   <button disabled={!valid||hours<1||hours>24||!Number.isFinite(at)||at>Date.now()} onClick={()=>{
     const t=end?at:Date.now();
     run({action:"preview",selection,target:selection==="incident"?"":target,incident:selection==="incident"?Number(target):0,from_ms:t-Math.floor(hours*3600000),through_ms:t});
   }}>Preview redacted bundle</button>
  </>}
 </>
}
export default function Diagnostics(){
 return <OperatorConsole title="Local diagnostic bundle" path="diagnostics">{({view},run)=><Investigation v={view} run={run}/>}</OperatorConsole>
}

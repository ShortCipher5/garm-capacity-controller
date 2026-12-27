import React,{useState} from "react";
import {useFreshReport} from "./fresh-report.jsx";
import {records,renewal} from "./rollout-review.js";
import {downloadJSON} from "./control.js";

const modes=["inspect","admit","drain","recover","deploy"];
function category(r,mode){
 return r.required?.includes(mode)?"required":r.optional?.includes(mode)?"optional":"inapplicable";
}
function remembered(key){
 try{
  const raw=localStorage.getItem(key);
  if(raw&&raw.length<=500000){
   const v=JSON.parse(raw);
   if(v.version===1&&v.rows&&typeof v.rows==="object")return v;
  }
 }catch{}
 return null;
}
function ComponentReview(){
 const [notes,load]=useState(null);
 async function open(file){
  load(null);
  try{
   if(!file||file.size>2000000)throw Error();
   const board=records(JSON.parse(await file.text()));
   if(board.length!==2)throw Error();
   load(renewal(board[0],board[1]));
  }catch{load([])}
 }
 return <details><summary>Compare private rollout evidence</summary>
   <label>Load two rollout records in chronological order for local review<input type="file" onChange={e=>open(e.target.files[0])}/></label>
   {notes?.length===0&&<p>Supply a valid pair from the rollout review.</p>}
   {notes?.map(n=><p key={n.title}>{n.title} · {n.owner} · {n.findings.join(". ")}</p>)}
   <a href="#continuity">Review component versions and installed witnesses</a>
 </details>
}
function Review({v}){
 const key="fleet.readiness.v1."+v.site+"."+v.session;
 const [prior,remember]=useState(()=>remembered(key)),[message,tell]=useState("");
 const [mode,choose]=useState("inspect"),[group,narrow]=useState("all"),[diff,changed]=useState(false);
 const [host,select]=useState("");
 const rows=Object.fromEntries(v.checks.map(r=>[r.key,r.proof]));
 const next={version:1,revision:v.revision,rows,at:v.observed_at,until:v.valid_until};
 const difference=r=>!prior?.rows[r.key]?"new":prior.revision!==v.revision?"context changed":prior.rows[r.key]!==r.proof?"changed":"same";
 const removed=Object.keys(prior?.rows||{}).filter(k=>!(k in rows)&&/^[a-f0-9]{64}$/.test(k));
 const hosts=[...new Set(v.checks.filter(r=>r.group==="host").map(r=>r.scope))];
 const selected=hosts.includes(host)?host:"";
 const relevant=v.checks.filter(r=>r.group!=="host"||!selected||r.scope===selected);
 const blocked=relevant.filter(r=>category(r,mode)==="required"&&r.state!=="ready");
 const visible=relevant.filter(r=>(group==="all"||group===r.group)&&(!diff||difference(r)!=="same"));
 function save(){
  try{
   localStorage.setItem(key,JSON.stringify(next));remember(next);tell("Saved historical fingerprints in this browser.");
  }catch{tell("Private storage unavailable. Export the redacted review instead.")}
 }
 function exportNotes(){
  const checks=v.checks.map(r=>({key:r.key,group:r.group,check:r.check.startsWith("Certificate ")?"Certificate and issuer":r.check,
    state:r.state,reason:r.check.startsWith("Certificate ")?"see private role inventory":r.reason,owner:r.owner,
    required:r.required,optional:r.optional,observed_at:r.observed_at,valid_until:r.valid_until,change:difference(r),next:r.next}));
  downloadJSON("readiness-review",{version:1,generation:v.generation,revision:v.revision,observed_at:v.observed_at,
   valid_until:v.valid_until,previous:prior?.at&&Number.isFinite(Date.parse(prior.at))?new Date(prior.at).toISOString():null,removed,checks,blockers:v.blockers,authorization:false});
 }
 return <>
  <p>Writer generation {v.generation} · source {v.build.slice(0,12)} · observed {v.observed_at} · refresh by {v.valid_until}</p>
  <p>Inspection only. A green check cannot grant capacity or establish installed acceptance. Simulation and private commissioning notes supply no live proof.</p>
  <ComponentReview key={v.revision}/>
  <div className="op-tools">{modes.map(m=><button key={m} aria-pressed={mode===m} onClick={()=>choose(m)}>{m} · {v.blockers[m]} fleet blockers</button>)}</div>
  <label>Scope<select value={selected} onChange={e=>select(e.target.value)}><option value="">All hosts</option>{hosts.map(h=><option key={h}>{h}</option>)}</select></label>
  <label>Evidence<select value={group} onChange={e=>narrow(e.target.value)}>{["all","site","host","service","backend"].map(g=><option key={g}>{g}</option>)}</select></label>
  <p role="status">{blocked.length?<>Hold {mode} · {blocked.length} required checks unresolved including shared dependencies. <a href={"#"+blocked[0].anchor}>{blocked[0].next}</a></>:"Current required checks satisfied for "+mode+". Confirm the owning service before acting."}</p>
  <p>{prior?"Last review "+prior.at+" · "+removed.length+" removed. "+(prior.revision!==v.revision?"Identity, policy or component context changed.":Date.parse(prior.until)<=Date.now()?"Prior proof expired.":"Historical comparison only."):"No prior review for this reader session."}</p>
  <label><input type="checkbox" checked={diff} onChange={e=>changed(e.target.checked)}/>Show changes only</label>
  <button onClick={exportNotes}>Export redacted differences</button>
  <button onClick={save}>Remember whole review</button>
  <button onClick={()=>{try{localStorage.removeItem(key);remember(null);tell("Cleared comparison.")}catch{tell("Storage unavailable.")}}}>Forget review</button>
  <p role="status">{message}</p>
  <div className="table-wrap"><table aria-label="Operating readiness"><thead><tr><th>Scope</th><th>Check</th><th>Evidence</th><th>Owner and next step</th></tr></thead>
   <tbody>{visible.map(r=><tr key={r.key}>
    <th scope="row">{r.group} · {r.scope}</th><td>{r.check} · {category(r,mode)}<br/>{r.state} · {r.reason}</td>
    <td>{difference(r)} · {r.observed_at}<br/>Expires {r.valid_until}</td>
    <td>{r.owner} · <a href={"#"+r.anchor}>{r.next}</a></td>
   </tr>)}</tbody></table></div>
  {!visible.length&&<p>No matching evidence. Shared blockers still apply.</p>}
 </>
}
export function Readiness({read,scope}){
 const [v,error,refresh]=useFreshReport(read,"readiness",scope);
 return <section id="readiness" className="card"><h2>Operating readiness</h2>
  {v?.checks?.length?<Review key={v.session} v={v}/>:<p role="status">{error?"Evidence unavailable. Keep operations on hold.":"Checking current evidence…"}</p>}
  <button onClick={refresh}>Refresh evidence</button>
 </section>
}

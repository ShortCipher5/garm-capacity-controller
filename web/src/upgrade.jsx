import React,{useState} from "react";
import {OperatorConsole} from "./operator-console.jsx";
import {downloadJSON,operationID} from "./control.js";

const components="protocol schema writer gateway controller allocator provisioner observer garm incus image runner ui".split(" ");
const blank={Backend:"DIR",Cohort:"",Versions:Object.fromEntries(components.map(k=>[k,{Current:"",Proposed:"",Compatibility:"unknown",Proof:"",Before:[],After:[],Irreversible:false}]))};
const stringify=x=>JSON.stringify(x,null,2);
function Plan({p}){
 return <section><h2>{p.Spec.Backend} · {p.State} · {p.Index} of {p.Stages?.length||0} stages recorded</h2>
 <p>Plan {p.ID} · cohort {p.Spec.Cohort}</p>
 <ol>{p.Stages?.map((s,i)=><li key={i}>
 <strong>{s.Components.join(", ")} · {s.Exclusive?"exclusive cutover":"reviewed mixed window"}</strong>
 <p>Renew {s.Renew.join(", ")} · owners {s.Owners.join(", ")}</p>
 <p>Retain for comparison {s.Retain?.join(", ")||"none"}</p>
 <p>Added {s.Added?.join(", ")||"none"} · removed {s.Removed?.join(", ")||"none"}</p>
 <p>{s.Recovery}</p></li>)}</ol>
 <details><summary>Declared versions and signed readbacks</summary><pre>{stringify(p)}</pre></details>
 </section>
}
function Upgrade({v,run}){
 const p=v.Current;
 const fresh=!p||["declared","complete","stopped"].includes(p.State);
 const [spec,edit]=useState(()=>stringify(p?.Spec||blank));
 const [sample,observe]=useState(()=>stringify({Complete:false,At:"",Authority:v.Gate.Authority,Evidence:"",Expected:0,Healthy:0,Queued:0,P95Seconds:0,Errors:0,Turnover:0,Seconds:300,IdleRegistrations:0,Running:0,Observed:Object.fromEntries(components.map(k=>[k,""]))}));
 const [query,freeze]=useState(null),[witness,sign]=useState(""),[review,approve]=useState(""),[error,say]=useState("");
 function clear(){freeze(null);sign("");approve("");say("")}
 async function preview(action){
  clear();
  try{
   const body={action,Plan:fresh?operationID():p.ID,Version:v.Version,Spec:fresh?JSON.parse(spec):{},Sample:["stop","declare"].includes(action)?{}:JSON.parse(sample)};
   const result=await run(body);
   if(result?.view.Next)freeze(body);
  }catch{say("Check JSON syntax and required fields.")}
 }
 const choices=fresh?["declare","plan"]:p.State==="hold"?["hold","stop"]:p.State==="interrupted"?["receipt","unchanged"]:["receipt","stop"];
 const signed=query&&!["declare","stop"].includes(query.action);
 return <>
 <p>Evidence review only. Installation, activation, restore and reopening intake require separate authority.</p>
 <p>Writer {v.Gate.Build||"unknown"} · schema {v.Gate.Schema} · {v.Gate.Charged} charged of {v.Gate.Slots} slots · {v.Gate.Backup?"verified recovery point "+v.Gate.Backup:"recovery point unavailable"}</p>
 <details><summary>Writer checks and drain dependencies</summary><pre>{stringify(v.Gate)}</pre></details>
 {p&&<Plan p={p}/>}
 {fresh&&<><p>Use SHA-256 digests and a cohort digest. Compatibility accepts same, unknown, mixed or offline. Declare saves unverified inventory only.</p>
 <label>Release inventory<textarea rows={16} value={spec} onChange={e=>{clear();edit(e.target.value)}}/></label></>}
 <p>Paste a newly observed inventory and equal-window counts. Set Complete only for a complete sample. A hold waits for independent readback. Stop preserves an outstanding step for reconciliation.</p>
 <label>Observer input<textarea rows={12} value={sample} onChange={e=>{clear();observe(e.target.value)}}/></label>
 {choices.map(k=><button key={k} onClick={()=>preview(k)}>Preview {k}</button>)}
 <p role="status">{error}</p>
 {query&&v.Next&&<>
 <h2>Proposed transition</h2><Plan p={v.Preview}/>
 <pre>{stringify(v.Next)}</pre>
 {v.Checks?.length?<ul role="alert">{v.Checks.map((s,i)=><li key={i}>{s}</li>)}</ul>:<>
 {signed&&<>
 <button onClick={async()=>{const r=await run(query);if(r?.view.Next?.Review===v.Next.Review&&!r.view.Checks?.length)downloadJSON("upgrade-review",{request:query,gate:r.view.Gate,plan:r.view.Preview,entry:r.view.Next});else clear()}}>Recheck and export review</button>
 <label>Observer signature for Witness<input value={witness} onChange={e=>sign(e.target.value)}/></label>
 <label>Independent release signature for Review<input value={review} onChange={e=>approve(e.target.value)}/></label>
 </>}
 <button disabled={signed&&![review,witness].every(x=>/^[a-f0-9]{128}$/.test(x))} onClick={async()=>{await run({...query,Review:v.Next.Review,Approval:review,Signature:witness});clear()}}>Record {query.action}</button>
 </>}
 </>}
 </>
}
export default function Upgrades(){
 return <OperatorConsole title="Staged upgrade review" path="upgrade">{({view},run)=><Upgrade key={view.Version} v={view} run={run}/>}</OperatorConsole>
}

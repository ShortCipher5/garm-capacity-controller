import React,{useState} from "react";
import {useFreshReport} from "./fresh-report.jsx";
import {downloadJSON} from "./control.js";

const steps=[
 "Recovery custodian verifies the independent digest, source lineage and transfer record.",
 "Writer operator documents fencing of old processes, queue replay and every newer operation.",
 "Host custodian checks original ownership, stock intake, storage receipts and missing inventory.",
 "Independent reviewer compares a disabled restore with a later original export and records every hold.",
 "Release owner reviews the prior compatible binaries, preserved state and rollback stop conditions separately."
];
function Review({v}){
 const s=v.status,p=s.last,m=p.manifest,l=m.ledger;
 const [checks,set]=useState([]),[result,show]=useState(null);
 async function load(file){
  show(null);
  try{
   if(!file||file.size>8*1024*1024)throw Error();
   const r=JSON.parse(await file.text());
   if(r.version!==1||r.manifest_sha256!==p.manifest_sha256||r.comparison?.resume_authorized!==false||
     !Number.isSafeInteger(r.disabled_recovery_ms)||r.disabled_recovery_ms<0||
     r.comparison.restored_snapshot?.last_source_sequence!==l.point.last_source_sequence)throw Error();
   show({duration:r.disabled_recovery_ms,loss:r.exposure_seconds,compared:!!r.later_sha256});
  }catch{show({invalid:true})}
 }
 return <>
  <h3>Last verified recovery point</h3>
  <p>{m.verified_at} · age {s.age_seconds} s · generation {l.generation} · schema {l.schema} · {s.retained} manifests</p>
  <p>Manifest SHA-256 <code>{p.manifest_sha256}</code></p>
  <p>Coverage {Object.keys(m.files).join(", ")}. Independent copies of host journals, stock evidence and trust material still required.</p>
  <p>Source through audit {l.point.last_source_sequence} · {s.audit_delta??"unknown"} newer sequence steps · {l.point.global_charged.runners} charged slots · {l.point.unlinked_inventory} unlinked · {l.pending_operations} pending writer operations</p>
  <p>Potential loss window {s.potential_loss_seconds} s from capture start · goal {s.loss_goal_seconds} s · {s.potential_loss_seconds>s.loss_goal_seconds?"outside goal":"within time goal"}. The window excludes unknown external effects.</p>
  <h3>Review a disabled restore</h3>
  <p>Use capacity-recovery offline with the independent digest. Open its private JSON report locally. No upload or activation. Measured machine time excludes operator review.</p>
  <input type="file" aria-label="Offline recovery report" onChange={e=>load(e.target.files[0])}/>
  <p role="status">{!result?"Recovery duration unknown":result.invalid?"Report does not match this point.":<>Unverified local report · {result.duration} ms to disabled comparison · {result.duration>s.recovery_goal_seconds*1000?"outside":"within"} {s.recovery_goal_seconds} s goal · {result.compared?"later export window "+result.loss+" s":"later operations unknown"}</>}</p>
  <p>Track handoffs here. Record independent approvals in the custody log. These marks grant no authority.</p>
  {steps.map((step,i)=><label key={i}><input type="checkbox" checked={checks.includes(step)} onChange={e=>set(e.target.checked?[...checks,step]:checks.filter(x=>x!==step))}/>{step}</label>)}
  <button onClick={()=>downloadJSON("disabled-review",{manifest_sha256:p.manifest_sha256,steps,reviewed:checks,local_report:result,resume_authorized:false})}>Export review notes</button>
 </>
}
export function Backups({read,scope}){
 const [v,error,refresh]=useFreshReport(read,"backups",scope);
 const w=v?.worker,s=v?.status;
 return <section id="backups" className="card">
  <h2>Backup and recovery</h2>
  <p>Restored copies stay permanently disabled. Preserve originals and retain all unresolved charges.</p>
  {s?<><p>{w.state} · next {w.next||"unscheduled"} · {w.failure||"no recorded failure"} · {s.warning}</p>
   {s.enabled?<p>Before a change, request a backup from Background job controls and wait for a new verified digest. <a href="#workers">Check progress</a></p>:<p>Configure private backup custody to schedule captures.</p>}
   {s.last?<Review key={s.last.manifest_sha256} v={v}/>:<p>No verified backup available.</p>}</>:<p role="status">{error?"Recovery status unavailable.":"Reading backup status…"}</p>}
  <button onClick={refresh}>Refresh recovery status</button>
 </section>
}

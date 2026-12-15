import React,{useEffect,useRef,useState} from "react";

const fmt=n=>Number.isFinite(n)?Number(n.toFixed(2)).toLocaleString():"—";
const pct=(x,total)=>total>0?fmt(100*x/total)+"%":"—";

export function ResourceAccounting({read,synthetic,inspect,Grid}){
 const pending=useRef(null);
 const [state,set]=useState(null);
 const [axis,group]=useState("repository");
 useEffect(()=>()=>pending.current?.abort(),[]);
 async function load(days){
  pending.current?.abort();
  const op=new AbortController();pending.current=op;
  const end=Date.now();
  const archive={synthetic,accounting:"true",from:new Date(end-days*86400000).toISOString(),until:new Date(end).toISOString()};
  set({busy:true});
  try{
   const p=await read("",{archive,signal:op.signal});
   if(!Array.isArray(p?.accounting?.usage)||!Array.isArray(p.accounting.hosts))throw Error();
   if(!op.signal.aborted)set({days,...p.accounting,removed:p.removed});
  }catch{if(!op.signal.aborted)set({error:true});}
 }
 const report=state?.usage?state:null;
 const totals=new Map();
 let total=0;
 for(const r of report?.usage||[]){
  const key=JSON.stringify(axis==="workflow"?[r.repository,r.workflow]:[r[axis]]);
  const row=totals.get(key)||{filter:axis==="workflow"?{repository:r.repository,workflow:r.workflow}:{[axis]:r[axis]},seconds:0,n:0,jobs:0,observed:0};
  row.seconds+=r.cpu_seconds;row.n+=r.measured;row.jobs+=r.jobs;row.observed+=r.observed_seconds;
  total+=r.cpu_seconds;
  totals.set(key,row);
 }
 return <section aria-label="Fleet CPU accounting">
 <h3>Where CPU time went</h3>
 <p>All {synthetic==="true"?"synthetic":"operational"} repositories · retained evidence, independent of the event filters below.</p>
 <div style={{display:"flex",flexWrap:"wrap",gap:8}}>{[[1,"24 hours"],[7,"7 days"],[30,"30 days"]].map(([n,label])=>
 <button key={n} type="button" aria-pressed={report?.days===n} className={report?.days===n?"":"quiet"} onClick={()=>load(n)}>Compare {label}</button>)}</div>
 {state?.busy&&<p role="status">Checking historical identities and counter coverage…</p>}
 {state?.error&&<p role="alert">Accounting unavailable. Try a shorter period and verify the archive reader. No partial totals shown.</p>}
 {report&&<>
 <p>{report.from.slice(0,16).replace("T"," ")} – {report.until.slice(0,16).replace("T"," ")} UTC · {report.removed} events previously evicted</p>
 <strong>{report.measured} of {report.jobs} job identities measured · {pct(report.measured,report.jobs)} coverage</strong>
 <p>CPU deltas cover observed execution intervals only. The percentage below uses measured job CPU as its denominator.</p>
 <p>{Object.entries(report.excluded).map(([why,n])=><small key={why}>{why} · {n} </small>)}</p>
 <label>Group measured usage by<select value={axis} onChange={e=>group(e.target.value)}>
 {["repository","workflow","group","server"].map(k=><option key={k} value={k}>{k}</option>)}</select></label>
 <Grid head={["Scope","Measured jobs","CPU seconds","Share of measured jobs","Mean mCPU"]} rows={[...totals.values()].sort((a,b)=>b.seconds-a.seconds).map(r=>{
 const label=Object.values(r.filter).map(x=>x||"Unknown").join(" / ");
 return [Object.values(r.filter).every(Boolean)?<button className="quiet" onClick={()=>inspect({...r.filter,synthetic,from:report.from,until:report.until})}>{label}</button>:label,
 r.n+" / "+r.jobs,r.n?fmt(r.seconds):"—",r.n&&total>0?<><progress value={r.seconds} max={total}/> {pct(r.seconds,total)}</>:"—",r.observed?fmt(1000*r.seconds/r.observed):"—"];
 })}/>
 <h4>Physical host reconciliation · CPU seconds</h4>
 {report.hosts.length?<Grid head={["Server","Wall time covered","Host execution","Matched jobs","Unattributed","Managed capsules / coverage"]} rows={report.hosts.map(h=>{
 const duration=(Date.parse(report.until)-Date.parse(report.from))/1000;
 const residual=h.executing_seconds-h.matched_job_seconds;
 return [h.server,pct(h.covered_seconds,duration),h.covered_seconds?fmt(h.executing_seconds):"—",h.matched_jobs?fmt(h.matched_job_seconds):"—",
 h.covered_seconds?residual<0?"Conflicting counters":fmt(residual):"—",h.managed_coverage_seconds?fmt(h.managed_seconds)+" / "+pct(h.managed_coverage_seconds,duration):"—"];
 })}/>:<p>No signed host CPU intervals. Check host counter collection and binding continuity.</p>}
 <small>Host execution estimates integrate executing ticks across stable intervals. Only complete job counter spans inside those intervals are deducted. The remainder includes OS, shared services, idle runners, setup, cleanup and unmeasured jobs. Capsule samples have their own coverage and overlap job usage. Do not add them.</small>
 </>}
 </section>;
}

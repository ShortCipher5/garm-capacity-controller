import React from "react";
import {OperatorConsole} from "./operator-console.jsx";
import {downloadJSON} from "./control.js";

function size(r){return r.cpu_millis+" mCPU · "+r.ram_mib+" MiB RAM · "+r.disk_mib+" MiB disk"}
function Evidence({data:d,title}){
 return <section><h3>{title}</h3>
  <p>{d.runs?.length||0} independent runs · {d.minimum_coverage_percent}% minimum CPU coverage · {d.failures} unsuccessful · {d.risks} risk flags · {d.gaps} gaps</p>
  {!!d.runs?.length&&<p>Measured peaks {size(d.peak)} · p95 {(d.p95_ms/1000).toFixed(1)} s · latest {d.latest}</p>}
  {Object.entries(d.excluded||{}).map(([reason,count])=><div key={reason}>{count} excluded · {reason}</div>)}
 </section>
}
function Profile({v,run}){
 const t=v.latest,active=t.approval&&!t.ended,p=v.proposal;
 return <>
  <h2>Workflow {v.config.workflow} · {v.config.mode}</h2>
  <p>{v.config.repository} · {v.status}</p>
  {p.from_revision>0&&<>
   <p>Current pool {p.from_pool} · revision {p.from_revision} · {size(p.before)}</p>
   <Evidence data={p.baseline} title="Recent first attempts"/>
   {v.config.mode!=="metrics"&&<p>Allowed alternative {p.to_pool} · revision {p.to_revision} · {size(p.after)}</p>}
  </>}
  {v.savings&&<p>Potential reduction per matching placement · {size(v.savings)}. Based on sampled runner usage including overhead.</p>}
  {v.review&&<>
   <p>Only future direct matches are eligible. The writer withdraws this preference after 24 hours or on policy drift, lost coverage, failed work, unsafe peaks or slower runs.</p>
   <button onClick={()=>run({action:"approve",review:v.review})}>Approve trial with automatic rollback</button>
  </>}
  {t.approval&&<>
   <h2>{active?"Approved trial":"Closed trial"}</h2>
   <p>{t.started} · {t.reason} · {t.ended}</p>
   <Evidence title="Frozen baseline" data={t.baseline}/>
   <Evidence title="Target pool after approval" data={t.observed}/>
   {active&&<button onClick={()=>run({action:"stop",review:t.approval})}>Withdraw approved preference</button>}
  </>}
  <button onClick={()=>downloadJSON("sizing-review",v)}>Export evidence</button>
 </>
}
export default function Sizing(){
 return <OperatorConsole title="Profile trials" path="sizing">{({view},run)=><Profile v={view} run={run}/>}</OperatorConsole>
}

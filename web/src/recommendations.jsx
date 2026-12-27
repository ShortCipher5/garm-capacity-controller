import React,{useState,useEffect} from "react";
import {OperatorConsole} from "./operator-console.jsx";
import {downloadJSON} from "./control.js";
import {Impact} from "./impact.jsx";

function Proposal({r,act}){
 const [note,set]=useState(""),x=r.alternatives;
 return <details>
  <summary>{r.repository} · {r.withheld||x[0].change+" · up to "+x[0].gain_seconds+" s"}</summary>
  <p>{r.eligible} exact samples · observed p95 {r.observed_p95_seconds} s · model baseline {r.model_p95_seconds??"unknown"} s · {r.late_days} late days · {r.smaller_fits} smaller fits · confidence {r.confidence}</p>
  <p>{r.decision?.owner||"Unassigned"} · {r.decision?.action||"New"} {r.decision?.reason} {r.decision?.snooze_until}</p>
  {x.map(o=><article key={o.field}>
   <h3>{o.field} · {o.change}</h3>
   <p>{o.withheld||"Candidate for review"} · {o.risk}</p>
   <p>Model p95 gain {o.gain_seconds} s · {o.cost_micros==null?"Cost unknown":o.cost_micros+" µ"+o.currency} · {o.displaced?.length||0} displaced</p>
   {o.displaced?.map(id=><code key={id}> {id} </code>)}
   {Object.entries(o.p95_gain_by_repository||{}).map(([repo,n])=><p key={repo}>{repo} · p95 gain {n} s</p>)}
  </article>)}
  <label>Reason for dismissal or owner slug<input value={note} onChange={e=>set(e.target.value)} maxLength={160}/></label>
  <button disabled={!note.trim()} onClick={()=>act(r,"dismiss",{reason:note})}>Dismiss</button>
  <button disabled={!note.trim()} onClick={()=>act(r,"assign",{owner:note})}>Assign</button>
  <button onClick={()=>act(r,"snooze")}>Snooze 24 hours</button>
  <button onClick={()=>act(r,"revisit")}>Revisit</button>
  {!r.withheld&&<>
   <button onClick={()=>act(r,"review")}>Open change review</button>
   <button onClick={()=>act(r,"track")}>Record baseline for follow-up</button>
  </>}
 </details>
}
function List({v,run}){
 const [hidden,show]=useState(false),[now,tick]=useState(Date.now);
 useEffect(()=>{const id=setInterval(()=>tick(Date.now()),1000);return ()=>clearInterval(id)},[]);
 if(Math.max(now,Date.now())>=Date.parse(v.valid_until))return <p role="alert">Recommendation expired. Refresh from the writer before reviewing changes.</p>;
 function act(r,action,fields={}){
  const prior=v.history?.find(h=>h.key===r.key)?.operation||"";
  run({key:r.key,evidence:r.evidence,action,prior,valid_until:v.valid_until,...fields});
 }
 return <>
  <p>{v.coverage} · {v.omitted} omitted · review by {v.valid_until}</p>
  <p>Ranked by eligible p95 improvement. Expected benefit ranges from zero to the replay gain under unchanged demand, setup and runtime. This is a sensitivity range. A negative gain indicates regression. No change keeps the baseline. Review displaced jobs before any independent action.</p>
  {v.draft&&<section>
   <h2>Reviewed proposal</h2>
   <Impact v={v.impact}/>
   <button onClick={()=>downloadJSON("proposed-policy",v.draft)}>Export draft</button>
   <p>Review the exported document separately in <a href="/#fleet-document" target="_blank" rel="noreferrer">Fleet policy</a>. It needs fresh validation and approval.</p>
  </section>}
  <label><input type="checkbox" checked={hidden} onChange={e=>show(e.target.checked)}/> Include snoozed and dismissed proposals</label>
  {!v.rows?.length&&<p>No comparable observed workload. Check current inventory, recorded timeline coverage and workflow routing.</p>}
  {v.rows?.filter(r=>hidden||r.decision?.action!=="dismiss"&&!(Date.parse(r.decision?.snooze_until)>Date.now())).map(r=><Proposal key={r.evidence} r={r} act={act}/>)}
  <h2>Host and profile alternatives</h2>
  {v.investment?<>
   <p>{v.investment.decision} · {v.investment.jobs} jobs · {v.investment.days} days</p>
   {v.investment.gaps?.map(g=><p key={g}>{g}</p>)}
   {v.investment.scenarios?.map(s=><p key={s.name}>{s.name} · {s.late} late · {s.unserved} unserved · {s.maintenance_misses} outage misses · {s.slower_misses} slower misses · monthly {s.monthly_cents??"unknown"} cents</p>)}
  </>:<p>Withheld until the planning report matches this feed and policy with current prices. No purchase is authorized.</p>}
  <h2>Decision history and measured outcomes</h2>
  {v.history?.map(h=><article key={h.operation}>
   <p>{h.at} · {h.repository} · {h.field} · {h.action} · {v.rows.some(r=>r.key===h.key&&r.evidence===h.evidence)?"Current evidence":"Advice expired or changed"}</p>
   <p>Observed {h.baseline_seconds} s across {h.samples} samples · expected gain {h.predicted_seconds} s</p>
   {h.action==="track"&&<button onClick={()=>act(h,"outcome")}>Record later eligible outcomes</button>}
   {h.actual_p95_seconds!=null&&<p>Later p95 {h.actual_p95_seconds} s across {h.eligible} eligible samples · observed change {h.baseline_seconds-h.actual_p95_seconds} s · {h.confounders?.join(" · ")||"No known conflict. Causality unproven."}</p>}
  </article>)}
 </>
}
export default function Recommendations(){
 return <OperatorConsole title="Capacity recommendations" path="recommendations">{({view},run)=><List v={view} run={run}/>}</OperatorConsole>
}

import React,{useState} from "react";
import {downloadJSON} from "./control.js";

const labels={current:"Current fleet",spread:"Spread work",smaller:"Smaller profiles",add:"Duplicate host",remove:"Withdraw host"};
const date=s=>new Date(s).toLocaleString();
function Workload({cost:x,money}){
 const repos=new Map();
 for(const [id,r] of Object.entries(x.workflows)){
  const name=id.slice(0,id.lastIndexOf("/"));
  repos.set(name,(repos.get(name)||0)+r.first_success_cents+r.retry_cents+r.failure_cents);
 }
 return <>
  <h4>Seven-day execution cost</h4>
  <p>Window estimate {money(x.window_cents)} · unattributed {money(x.unattributed_cents)}. Execution uses slot time at a fixed 30-day rate. Unattributed includes overhead, idle time, missing work and rounding.</p>
  {[...repos].map(([repo,n])=><p key={repo}>Repository {repo} · {money(n)}</p>)}
  <div className="table-wrap"><table><thead><tr><th>Source / repository / workflow</th><th>Executions</th><th>First successes</th><th>Successful retries</th><th>Unsuccessful</th></tr></thead>
  <tbody>{Object.entries(x.workflows).map(([id,row])=><tr key={id}><td>{id}</td><td>{row.executions}</td><td>{money(row.first_success_cents)}</td><td>{money(row.retry_cents)}</td><td>{money(row.failure_cents)}</td></tr>)}</tbody></table></div>
  <h4>Current monthly cost by slot state</h4>
  <p>Idle {money(x.idle_monthly_cents)} · held {money(x.held_monthly_cents)} · remaining {money(x.other_monthly_cents)} · total {money(x.monthly_cents)}. This projects the latest snapshot independently of the seven-day breakdown.</p>
 </>
}
export function PlanningReport({history,error}){
 const [stamp,select]=useState("");
 const r=history?.find(x=>x.at===stamp)||history?.at(-1);
 if(!r)return error?<p role="alert">{error}</p>:null;
 const c=r.inputs;
 const money=n=>n==null||!c.currency?"—":c.currency+" "+(n/100).toFixed(2);
 return <section>
  <h3>Infrastructure planning</h3>
  {error&&<p role="alert">{error}</p>}
  <label>Published report<select value={r.at} onChange={e=>select(e.target.value)}>{[...history].reverse().map(x=><option key={x.at} value={x.at}>{date(x.at)}</option>)}</select></label>
  <button onClick={()=>downloadJSON("planning-"+r.at.slice(0,10),r)}>Export report and assumptions</button>
  <p><strong>{r!==history.at(-1)?"Historical decision · ":""}{r.decision}</strong></p>
  {r.gaps?.map(g=><p key={g}>{g}</p>)}
  <p>{r.jobs} jobs over {r.days} days · {r.observed_late_days} observed days above {c.target_seconds} s · {r.waiting} waiting · {r.missing} evidence gaps · policy {r.policy_revision}</p>
  {r.population&&<p>All scenarios and stresses use {r.population.modeled} of {r.population.considered} records
    ({r.population.lower_bounds} modeled from first sightings).
    {Object.entries(r.population.omitted).map(([why,n])=><span key={why}> · omitted {n} for {why.replaceAll("_"," ")}</span>)}</p>}
  <p>Duplicate {c.duplicate_host} · withdraw {c.withdraw_host} · test maintenance on {c.maintenance_host} · monthly budget {c.budget_cents?money(c.budget_cents):"unavailable"}</p>
  {r.scenarios?.length>0&&<>
   <p>Simulation uses the same arrivals, setup and retirement durations across scenarios. An outage and 20% longer runtimes are separate stresses. Misses include unserved jobs. Costs show ±20% sensitivity.</p>
   <div className="table-wrap"><table><thead><tr><th>Scenario</th><th>Monthly estimate</th><th>Late</th><th>Unserved</th><th>Days missed</th><th>Min free slots</th><th>Outage misses</th><th>Slower misses</th><th>Repository p95</th></tr></thead>
    <tbody>{r.scenarios.map(x=><tr key={x.name}>
     <td>{labels[x.name]}{x.name==="smaller"&&" · "+x.resized+" resized"}</td>
     <td>{money(x.monthly_cents)}<br/>{money(x.minus_20_percent_cents)} – {money(x.plus_20_percent_cents)}</td>
     <td>{x.late}</td><td>{x.unserved}</td><td>{x.late_days}</td><td>{x.minimum_free_slots}</td><td>{x.maintenance_misses}</td><td>{x.slower_misses}</td>
     <td>{Object.entries(x.p95_seconds).map(([id,t])=><div key={id}>{id} · {t} s</div>)}</td>
    </tr>)}</tbody></table></div>
  </>}
  {r.cost&&<Workload cost={r.cost} money={money}/>}
 </section>
}

import React,{useEffect,useRef,useState} from "react";
import {targetPools} from "./queue-targets.js";

export function TargetEditor({policy,update}){
  const q=policy.queue_targets??{version:1,promote:false,rules:[]};
  const rules=rows=>update({...q,rules:rows});
  return <details><summary>Queue service targets · {q.rules.length} rules</summary>
    <p>A workflow rule replaces the repository rule, which replaces the outer group rule. Use whole seconds up to seven days. First choice on a free pool applies only while eligible demand competes. The writer checks the combined slots against configured budgets.</p>
    <label><input type="checkbox" checked={q.promote} onChange={e=>update({...q,promote:e.target.checked})}/> Apply priorities, reserved slots and age boosts to new DIR proposals</label>
    <p>Leave off for reporting only. The planner uses stock job age for boosts. Target compliance uses observed queue timing. Check displaced jobs in the queue preview before saving.</p>
    {q.rules.map((r,i)=>{
      function change(patch){
        const next={...r,...patch};
        for(const name of ["repository","workflow","reserved_pools","boost","boost_after_seconds"])if(next[name]===undefined||next[name]===0||next[name].length===0)delete next[name];
        rules(q.rules.map((a,n)=>n===i?next:a));
      }
      return <fieldset key={i}><legend>Target {i+1}</legend>
        <label>Outer group<select required value={r.group} onChange={e=>change({group:e.target.value,repository:"",workflow:"",reserved_pools:[]})}>
          <option value="">Choose a group</option>{policy.groups?.filter(g=>!g.parent_id).map(g=><option key={g.id} value={g.id}>{g.name}</option>)}
        </select></label>
        <label>Repository<select value={r.repository??""} onChange={e=>change({repository:e.target.value,workflow:"",reserved_pools:[]})}>
          <option value="">Group default</option>{policy.repositories.filter(a=>targetPools(policy,{group:r.group,repository:a.id}).length).map(a=><option key={a.id}>{a.id}</option>)}
        </select></label>
        <label>Workflow ID (optional)<input disabled={!r.repository} value={r.workflow??""} pattern="[1-9][0-9]*" onChange={e=>change({workflow:e.target.value})}/></label>
        {[["p95_seconds","P95 goal",1],["max_seconds","Maximum wait",1],["priority","Priority",0],["boost_after_seconds","Boost after",0],["boost","Priority increase (up to 1000)",0]].map(([key,label,min])=>
          <label key={key}>{label}<input type="number" required min={min} value={r[key]??0} onChange={e=>change({[key]:e.target.value===""?"":Number(e.target.value)})}/></label>)}
        <details><summary>Reserved slots · {r.reserved_pools?.length??0}</summary>
          {targetPools(policy,r).map(p=><label key={p}><input type="checkbox" checked={!!r.reserved_pools?.includes(p)} onChange={e=>change({reserved_pools:e.target.checked?[...r.reserved_pools||[],p]:r.reserved_pools.filter(id=>id!==p)})}/>{p}</label>)}
        </details>
        <button type="button" onClick={()=>rules(q.rules.filter((_,n)=>n!==i))}>Remove target</button>
      </fieldset>
    })}
    <button type="button" disabled={q.rules.length>=128} onClick={()=>rules([...q.rules,{group:"",p95_seconds:300,max_seconds:900,priority:0}])}>Add target</button>
  </details>
}

const identity=s=>[s.group,s.repository,s.workflow,"revision "+s.revision].filter(Boolean).join(" / ");
export function TargetReport({read}){
  const [report,set]=useState(null);
  const pending=useRef(null);
  useEffect(()=>()=>pending.current?.abort(),[]);
  async function refresh(){
    pending.current?.abort();
    const c=pending.current=new AbortController();
    set({status:"Reading…"});
    try{
      const v=await read("queue-targets",{},{signal:c.signal});
      if(!c.signal.aborted)set(v);
    }catch{if(!c.signal.aborted)set({status:"Target report unavailable"})}
  }
  return <section><h3>Queue service targets</h3>
    <button onClick={refresh}>Read target compliance</button>
    {report&&<>
      <p role="status">{report.status} {report.observed_at&&"as of "+new Date(report.observed_at).toLocaleString()} · {report.unmatched??0} unmatched observations {report.partial&&" · partial feed"}{report.truncated&&" · bounded history"}</p>
      {!!report.months?.length&&<>
        <p>UTC start month or current queue snapshot. Percentiles use exact observations. Known breaches include lower bounds. Missing or incomplete observations remain in the total. Goals reflect the policy at first recorded assessment.</p>
        <div className="table-wrap"><table><thead><tr><th>Window</th><th>Target</th><th>Exact / total</th><th>P95 / goal s</th><th>Max / goal s</th><th>Known breaches</th><th>Excess s</th></tr></thead>
          <tbody>{report.months.map((r,i)=><tr key={i}><td>{r.month}</td><td>{identity(r.scope)}</td><td>{r.exact} / {r.total}</td>
            <td>{r.p95_seconds??"—"} / {r.scope.p95_seconds} {r.p95_seconds>r.scope.p95_seconds?"above goal":""}</td>
            <td>{r.maximum_seconds??"—"} / {r.scope.max_seconds}</td><td>{r.over_max}</td><td>{r.excess_seconds}</td></tr>)}</tbody></table></div>
      </>}
      {report.current?.map(l=><details key={JSON.stringify(l.key)}><summary>Job {l.key.job} · {l.signal} · {l.basis==="unknown"?"unknown wait":l.wait_seconds+" s"} · {l.breach_seconds} s over maximum</summary>
        <p>{identity(l.scope)} · {l.basis} · {l.evidence}. {l.advice}</p>
        {l.valid_until&&<p>Forecast valid through {new Date(l.valid_until).toLocaleString()}</p>}
        <p>Competing proposals · {l.competitors?.join(", ")||"no current evidence"}</p>
      </details>)}
    </>}
  </section>
}

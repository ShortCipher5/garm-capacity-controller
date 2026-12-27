import React,{useState} from "react";
import {differences,reapply,replay} from "./policy-scenario.js";
import {validateBrokerPolicy} from "./broker-policy-client.js";
import {routes,matchWait,dimensions} from "./operations.js";

export function Rebase({base,draft,current,apply}){
  const [selected,setSelected]=useState([]);
  const [issue,setIssue]=useState("");
  const rows=differences(base,draft,current.policy);
  return <section><h3>Review concurrent edits · revision {current.policy.revision}</h3>
    <p>Choose local edits to copy into the newly read revision. New or removed resources require separate review. This replaces the local draft only.</p>
    {rows.some(r=>!r.canApply)&&<p>Read-only rows include membership, parent changes, removed resources and edits from another operator. Rebuild structural changes after reviewing the current policy.</p>}
    {rows.map((r,i)=><label key={i}><input type="checkbox" disabled={!r.canApply} checked={selected.includes(i)}
      onChange={e=>setSelected(e.target.checked?[...selected,i]:selected.filter(n=>n!==i))}/>
      {r.path.join(" / ")} · {r.field} · original {JSON.stringify(r.before)??"absent"} · current {JSON.stringify(r.current)??"absent"} · draft {JSON.stringify(r.after)??"absent"}</label>)}
    <button type="button" onClick={()=>{
      try{
        const next=reapply(current.policy,selected.map(i=>rows[i]));
        validateBrokerPolicy(next);apply(next);
      }catch{setIssue("Selected edits conflict with current membership or limits. Revise the selection.");}
    }}>Replace draft with current policy and chosen edits</button>
    {issue&&<p role="alert">{issue}</p>}</section>;
}
export function Scenario({data,hosts,scaling,base,draft,activity,review,checking}){
  const [extra,setExtra]=useState(false);
  const [frozen,freeze]=useState(null)
  const snapshot={data,hosts,scaling,activity,revision:base.revision,now:Date.now()}
  const locked=frozen&&frozen.revision===base.revision
  if(locked)({data,hosts,scaling,activity}=frozen)
  if(!scaling||scaling.broker_policy_revision!==base.revision)return <p><a href="#scaling-limits">Load matching scaling limits</a> to compare placement order.</p>;
  const available=routes(data,scaling,hosts,locked?frozen.now:snapshot.now);
  const waiting=(activity?.rows||[]).filter(j=>j.state==="queued")
  const decisions=waiting.map(j=>matchWait(j,data.fleet_summary?.recent_waits,activity.rows)[0]).filter(Boolean)
  let matched=0
  const demand=available.flatMap(route=>{
    const waits=decisions.filter(w=>w.pool===route.p.pool_id&&w.host===route.id);
    const holds=route.reasons.filter(r=>!r.endsWith(" limit")&&!["Repository cap","Pool cap"].includes(r));
    const item={pool:route.p.pool_id,host:route.id,holds};
    return [...waits.map(w=>{
      matched++
      const match=activity?.rows.filter(j=>j.state==="queued"&&j.job===w.job_id&&j.repo===w.repository_id&&j.workflow===w.workflow_id);
      const timing=match?.length===1?match[0].span:null;
      return {...item,workflow:w.workflow_id,label:"Reported job "+w.job_id,age:timing?.basis==="observed_endpoints"?Number(timing.nanoseconds)/1e9:0};
    }),...(extra?[{...item,label:"Example "+route.p.size_profile+" on "+route.id,age:0}]:[])];
  });
  let rows;
  try{
    validateBrokerPolicy(draft);
    if(demand.length<=64)rows=[replay(base,scaling,demand),replay(draft,scaling,demand)];
  }catch{}
  return <details><summary>Preview queue order and capacity</summary>
    <button type="button" className="quiet" onClick={()=>freeze(locked?null:structuredClone(snapshot))}>{locked?"Release snapshot":"Freeze current queue and budgets"}</button>
    <p>{locked?"Frozen":"Latest"} capacity {scaling.observed_at} · jobs {activity?.observed_at??"unavailable"} · {matched} of {waiting.length} reported waiting jobs mapped. Latest refusal per uniquely identified job only. Refresh the policy before saving. Recorded refusals can be historical. Only exact waits age at 30 minutes when priorities are configured. Unknown ages compare as new. The preview uses observed wait for service boosts. Stock creation age at planning can differ. Weight 2 targets twice the dominant resource share of 1 at equal priority, without guaranteeing two jobs. Existing charges stay reserved.</p>
    <details><summary>Original charges retained in both scenarios</summary>
      <p>mCPU / RAM MiB / disk MiB / slots. A retained charge does not establish runner activity.</p>
      {[scaling.global,...(scaling.hosts||[]),...(scaling.groups||[])].map((r,i)=>
        <p key={i}>{r.id||"Fleet"} · {dimensions.map(k=>(r.charged||r.allocated)?.[k]??"?").join(" / ")}
          {r.placement_hold && " · placement held"}</p>)}
    </details>
    <label><input type="checkbox" checked={extra} onChange={e=>setExtra(e.target.checked)}/> Include one hypothetical request per mapped host and pool</label>
    {!rows?<p>Check draft validity and snapshot coverage. Preview supports up to 64 requests.</p>:!demand.length?<p>No matching placement decisions. Try example demand.</p>:
      <div className="table-wrap"><table><thead><tr><th>Request</th><th>Saved</th><th>Draft</th></tr></thead><tbody>
        {demand.map((d,i)=><tr key={i}><td>{rows[0].some(c=>c.index===i&&c.position)&&!rows[1].some(c=>c.index===i&&c.position)&&<strong>Displaced · </strong>}{d.label} · {d.pool} · {d.host}</td>{rows.map((run,j)=>{
          const c=run.find(r=>r.index===i);
          return <td key={j}>{c.position?"Rank "+c.position:"Waiting · "+c.reasons.join(", ")}
            <small>Group {c.group||"unverified"} · service priority {c.service}{c.reserved?" · reserved":""} · weighted dominant share {(100*c.groupShare).toFixed(1)}%</small>
            Repository dominant share {(100*c.dominant).toFixed(1)}% · weighted share {(100*c.share).toFixed(1)}%{c.aged&&" · aged"}</td>;
        })}</tr>)}</tbody></table></div>}
    {review && <button type="button" className="quiet" disabled={!locked||checking||!rows} onClick={()=>review(true)}>
      Recheck revision and open draft review</button>}
    <p>Simulated starts only. Candidate routes, retained inventory holds and physical ceilings stay fixed. No preemption, new eligibility, idle transfers or release is assumed.</p>
  </details>;
}

import React,{useState,useEffect} from "react";

const stamp=t=>t?new Date(t*1000).toLocaleString():"Not supplied";
const editable=["legacy","submitted","information","revised","approved","failed"];

function Proposal({v,r=undefined,review}){
  const [cap,setCap]=useState(r?.requested_cap||v.saved_cap+1);
  const [minutes,duration]=useState(60);
  const [start,schedule]=useState("");
  const [reason,explain]=useState(r?.justification||"");
  const maintenance=v.role==="server_operator";
  const from=start?Math.floor(Date.parse(start)/1000):Math.floor(Date.now()/1000);
  const until=from+minutes*60;
  const valid=reason.trim()&&minutes>=1&&minutes<=43200&&until<=v.expires_unix&&
    (maintenance?start&&from*1000>=Date.now()-60000:cap>v.saved_cap&&cap<=1000000);
  return <fieldset>
    <legend>{r?"Revise":"New"} {maintenance?"maintenance window":"temporary capacity request"}</legend>
    {maintenance?<label>Window start in local time<input type="datetime-local" value={start} onChange={e=>schedule(e.target.value)}/></label>:
      <label>Desired runner cap · saved cap {v.saved_cap}<input type="number" min={v.saved_cap+1} max="1000000" value={cap} onChange={e=>setCap(Number(e.target.value))}/></label>}
    <label>Duration in minutes<input type="number" min="1" max="43200" value={minutes} onChange={e=>duration(Number(e.target.value))}/></label>
    <p>Ends {stamp(until)} · Must fit inside the grant. {maintenance?"An independent operator must verify drain and return.":"Only the repository ceiling changes. Existing pool and host limits still apply."}</p>
    <label>Justification<input maxLength={256} value={reason} onChange={e=>explain(e.target.value)}/></label>
    <button disabled={!valid} onClick={()=>review({request:{action:r?"revise":"submit",id:r?.id,sequence:r?.history.at(-1).sequence,runners:maintenance?0:cap,start_unix:from,until_unix:until,reason}})}>Review proposal</button>
  </fieldset>
}

function Impact({x}){
  return <section>
    <h4>Review workload impact</h4>
    {x.hold&&<p role="alert">{x.hold}</p>}
    <p>Saved cap {x.saved_cap} · {x.charged} charged · {x.fleet_runner_headroom} uncharged fleet slots · inventory {x.inventory_ready?"ready":"unavailable"}</p>
    <p>{x.eligible_lanes_now} eligible lanes now → {x.eligible_lanes_after} proposed. Each count describes individual fits. Simultaneous starts require a shared budget check.</p>
    {x.queue_at?<p>Observed {new Date(x.queue_at).toLocaleString()} · {x.affected_jobs} waiting · {x.queued_at_risk} potentially displaced · {x.wait_samples?x.min_wait_seconds+"–"+x.max_wait_seconds+" s estimated additional wait for "+x.wait_samples+" jobs":"wait estimate unavailable"}</p>:<p>Queue, displacement and wait evidence unavailable.</p>}
    {x.queue_targets?.map(t=><p key={[t.group,t.repository,t.workflow].join("/")}>{t.group} · {t.repository||"all repositories"} · {t.workflow||"all workflows"} · p95 target {t.p95_seconds}s · maximum {t.max_seconds}s</p>)}
    <details><summary>Affected pools and workflows</summary>{x.affected_pools_and_workflows?.map(p=><p key={p}>{p}</p>)}</details>
  </section>
}

function Case({r,v,review,now}){
  const [reason,note]=useState("");
  const admin=v.role==="fleet_admin",canEdit=editable.includes(r.state);
  const left=Math.max(0,Math.ceil((r.until_unix-now)/60));
  const step=r.history.at(-1);
  function button(action,label,disabled=false){
    return <button disabled={disabled||!reason.trim()} onClick={()=>review({request:{action,id:r.id,sequence:step.sequence,reason,evidence_sha256:r.impact?.evidence_sha256}})}>{label}</button>
  }
  return <article className="card" id={"request-"+r.id} tabIndex={-1}>
    <h3>{r.kind} · {r.state} · {r.scope}</h3>
    <p>{r.justification||"Original proposal needs a window and justification."}</p>
    {r.kind==="capacity"&&<p>Requested change from {r.current_cap} to {r.requested_cap} runners</p>}
    {r.until_unix>0&&<p>{stamp(r.start_unix)} – {stamp(r.until_unix)} · {left} min until expiry</p>}
    <p>Owner {r.owner} · {r.routing} · request <code>{r.id}</code></p>
    {r.impact&&<Impact x={r.impact}/>}
    {r.kind==="maintenance"&&r.applied_operation&&<p>Pause recorded. Idle runners may still receive jobs. Follow the separate maintenance controls through verified return.</p>}
    <details><summary>History · {step.reason}</summary>
      <ol>{r.history.map(s=><li key={s.operation}>{stamp(s.at_unix)} · {s.state} · {s.reason} · sequence {s.sequence} · <code>{s.operation}</code></li>)}</ol>
      {r.applied_operation&&<p>Applied operation <code>{r.applied_operation}</code></p>}
    </details>
    {canEdit&&!admin&&<details><summary>Revise proposal</summary><Proposal v={v} r={r} review={review}/></details>}
    {(canEdit||admin&&["expired","conflict"].includes(r.state))&&<>
      <label>Reason visible to requester<input value={reason} maxLength={256} onChange={e=>note(e.target.value)}/></label>
      {admin?canEdit?<>
        {button("information","Request information")}
        {button("reject","Reject")}
        {!["legacy","information"].includes(r.state)&&<>
          {button("approve","Review approval",!left)}
          {r.routing==="signed short window"&&button("priority","Review low-risk approval",!left)}
          {r.state==="approved"&&button("apply",r.kind==="maintenance"?"Review intake pause":"Review temporary increase",!left)}
        </>}
      </>:button("reconcile","Confirm reconciliation"):button("withdraw","Withdraw")}
    </>}
  </article>
}

export default function Requests({v,review}){
  const [now,tick]=useState(()=>Date.now()/1000);
  useEffect(()=>{const timer=setInterval(()=>tick(Date.now()/1000),10000);return ()=>clearInterval(timer)},[]);
  if(!["fleet_admin","server_operator","repository_admin"].includes(v.role))return null;
  const rows=v.requests||[];
  return <section id="request-inbox" tabIndex={-1}><h2>Request inbox</h2>
    {v.role!=="fleet_admin"&&<Proposal v={v} review={review}/>}
    {rows.length===0&&<p>No visible requests.</p>}
    {rows.map(r=><Case key={r.id+r.history.at(-1).sequence} r={r} v={v} review={review} now={now}/>)}
  </section>
}

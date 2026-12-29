import {usePage} from "./page.jsx";
import {matchedRelease} from "./lane-evidence.js";
import {useWorkflowReview} from "./workflow-review.jsx";
import {jobKey,fresh} from "./shift.js";
import {retainRoutes,compareOriginals,drainImpact} from "./withdrawal.js";
import {WithdrawalReadback,DrainTimeline} from "./withdrawal.jsx";
import {FleetViews,matchesRoute} from "./fleet-views.jsx";
import {PrivatePlan} from "./private-plan.jsx";
import {Incidents,Pressure,JobEvidenceLink} from "./operations.jsx";
import React,{useEffect,useRef,useState} from "react";
import {JobForecast,ForecastReview} from "./forecast.jsx";
import {elapsed,forecast,matchWait,readings,routes} from "./operations.js";
import {hostPauseReasons} from "./lifecycle.js";
import {describeWait} from "./operator-overview.jsx";
import {completeRunnerStates} from "./server-runner-states.jsx";
import {downloadHistory} from "./comparisons.js";

const clock=t=>new Date(t).toLocaleTimeString();
function Meter({value,percent}){
  if(!Number.isFinite(value))return <>—</>;
  return <div className={value>=percent?"meter pressure":"meter"}><progress max="100" value={value}/>{value.toFixed(1)}%{value>=percent?" · pressure":""}</div>;
}
function rolloutLabel(stage){
  switch(stage){
    case "initial_only":return "First launch only";
    case "successor_approval":return "Successor approval required";
    case "full_policy":return "Full host policy configured";
    case "mixed":return "Review each pool’s approval";
    case "held":return "Host policy held";
    default:return "Writer policy unknown";
  }
}
function Commissioning({stage}){
  switch(stage){
    case "initial_only":return <><strong>Host operator</strong> · Verify signed commissioning, custody and generation fence for the first original only.</>;
    case "successor_approval":return <>
      <strong>Host operator</strong> · Preserve the original journal. Verify setup, custody, storage exclusion and generation fence. Match the onboarding check to the writer pin.<br/>
      <strong>Writer operator</strong> · Review this host’s policy change offline and obtain separate writer approval. Restart alone cannot enable successors.
    </>;
    case "full_policy":return <><strong>Capacity operator</strong> · Verify fresh inventory, route eligibility and custody for each request. Policy alone cannot establish turnover.</>;
    case "mixed":return <><strong>Writer operator</strong> · Check each pool’s original scope and approval separately. Policies differ on this host.</>;
    case "held":return <><strong>Writer operator</strong> · Review host eligibility and workflow allowlists. Preserve outstanding charges.</>;
    default:return <><strong>Writer operator</strong> · Request a current policy observation for this host and pool before assessing successor eligibility.</>;
  }
}
function observationAge(host,data){
  const observed=Date.parse(host.observed_at),snapshot=Date.parse(data.observed_at);
  if(!(observed>0&&snapshot>=observed))return "Backend age unknown";
  return "Backend age at snapshot · "+elapsed({nanoseconds:(snapshot-observed)*1e6});
}
function HostEvidence({host,data,percent,children}){
  const rows=host.diskRows||[];
  const checks=hostPauseReasons(host,data);
  if(data.guarded_inventory_hold)checks.push("Inventory paused. Review the writer hold.");
  if(!rows.length||rows.some(d=>d.state!=="current"))checks.push("Runner storage unknown. Check the filesystem monitor.");
  for(const d of rows.filter(d=>d.state==="current")){
    for(const metric of ["Bytes","Inodes"]){
      const free=d["available"+metric],total=d["total"+metric];
      if(free*100n<=total*BigInt(100-percent))
        checks.push(d.pool+" · "+String(free)+" of "+String(total)+" "+metric.toLowerCase()+" free. Inspect runner storage.");
    }
  }
  if(!completeRunnerStates(host))checks.push("Runner states unknown. Reconcile the charged slots.");
  else if(host.runner_states.held)checks.push(host.runner_states.held+" held. Verify the original outcome before reuse.");
  return <details>
    <summary>{host.id} · {checks.length?checks.length+" to review":"Review evidence"} · Storage and reserves</summary>
    <div className="commission-review">
      <strong>{rolloutLabel(host.writer_rollout)}</strong> · {observationAge(host,data)}
      <p><Commissioning stage={host.writer_rollout}/></p>
    </div>
    {checks.length>0&&<ul>{checks.map(reason=><li key={reason}>{reason}</li>)}</ul>}
    <p>Backend observation · {Date.parse(host.observed_at)>0?new Date(host.observed_at).toLocaleString():"unknown"}</p>
    <a href={"#server-"+encodeURIComponent(host.id)}>Inspect {host.id}</a> · <a href="#lifecycle">Check claims and retirement</a>
    {children}
  </details>;
}
function ServerMetrics({data,hosts,options,read,percent,interrupted,cycle}){
  const [view,setView]=useState(null);
  const [busy,setBusy]=useState(false);
  const active=useRef(null);
  useEffect(()=>()=>{active.current?.abort();active.current=null;},[]);
  const previous=useRef(cycle);
  useEffect(()=>{
    if(previous.current===cycle)return;
    previous.current=cycle;
    active.current?.abort();
    if(read&&hosts.length&&!interrupted)void load();
  },[cycle]);
  async function load(){
    const op=new AbortController();
    active.current=op;
    setBusy(true);setView(null);
    const samples=new Map();
    const todo=hosts.slice();
    async function next(){
      while(todo.length&&!op.signal.aborted){
        const host=todo.shift().id;
        try{samples.set(host,await read(host,{limit:120,signal:op.signal}));}
        catch{samples.set(host,[]);}
      }
    }
    await Promise.all(Array.from({length:4},next));
    if(active.current===op){setView({data,samples});setBusy(false);}
  }
  return <article className="daily-card" id="daily-servers" tabIndex={-1}>
    <div className="daily-title"><h2>Server utilization</h2><button type="button" className="quiet" onClick={load} disabled={busy||!read||!hosts.length||interrupted}>{busy?"Reading…":"Read server metrics"}</button></div>
    <div className="table-wrap" tabIndex={0} role="region" aria-label="Server utilization and charged slots"><table><thead><tr>{["Server","CPU","RAM","Root disk","Charged"].map(t=><th style={{whiteSpace:"nowrap"}} key={t}>{t}</th>)}</tr></thead>
    <tbody>{hosts.map(h=>{
      const samples=!interrupted&&view?.data===data?view.samples.get(h.id):null;
      const os=samples?.at(-1)?.os;
      const usage=readings(os,Date.now());
      return <tr key={h.id}><td><a href={"#server-"+encodeURIComponent(h.id)}>{h.id}</a>
        <small>{!h.observation_fresh||h.backend_binding_status!=="bound_observation"?"Health unknown":!h.last_observed_healthy?"Unhealthy":"Healthy"}
        {h.new_claims_paused&&" · Claims paused"}</small>
        <small>{rolloutLabel(h.writer_rollout)}</small>
        {h.fair_status?.runtime&&<small>{h.fair_status.runtime.shares_millis?.length ? "Adaptive DIR quota" : h.fair_status.runtime.dir_slices?.length ? "DIR aggregate" : "Service only"} · {h.fair_status.runtime.applied_millis} / {h.fair_status.runtime.ceiling_millis} mCPU</small>}
        {h.fair_use&&<small>{h.fair_status?.reason||"CPU allowance unavailable"}{h.fair_status?.windows?.map(w=><span key={w.minutes}> · {w.minutes}m {Math.round(w.average_bp/100)}% / {w.limit_bp/100}% · {Math.max(0,w.remaining_seconds/60).toFixed(1)} host-min left{w.recovery_seconds!=null&&" · estimated crossing in "+Math.ceil(w.recovery_seconds/60)+" min"}</span>)}</small>}
        {samples&&<small>{usage.some(Number.isFinite)?(usage.some(n=>n>=percent)?"Pressure":"Metrics")+" · "+clock(os.observed_unix_ms):"No fresh metrics"}</small>}</td>
        {[0,1,2].map(i=><td key={i} data-field={["CPU","RAM","Root disk"][i]}><Meter percent={percent} value={usage[i]}/></td>)}
        <td data-field="Charged">{h.allocated.runners} / {h.budget.runners}</td></tr>;
    })}</tbody></table></div>
    {!hosts.length&&<a href="#servers">Inspect your first server</a>}
    <div id="daily-held"><strong>Held allocations</strong>
      {hosts.map(h=><p key={h.id}>{h.id} · {completeRunnerStates(h)?h.runner_states.held:"Unknown"} held</p>)}
      <a href="#outstanding">Search all allocations</a> · <a href="#lifecycle">Inspect original claims</a> · <a href="#daily">Back to fleet counts</a>
    </div>
    <p>Measured Linux usage · — means unavailable. Charged slots include holds.</p>
    {hosts.length>0&&<>
      <h3>Host readiness</h3>
      <p>Unattended operation is unverified. Expand a host for commissioning steps. Health and usage do not authorize placement.</p>
    </>}
    {hosts.map(h=>{
      const rows=h.diskRows||[];
      const samples=!interrupted&&view?.data===data?view.samples.get(h.id):null;
      const trend=readings(samples?.at(-1)?.os,Date.now()).length&&forecast((samples||[]).map(s=>[s.os?.observed_unix_ms,s.os?.root_kib-s.os?.available_root_kib]),samples?.at(-1)?.os?.root_kib,180000);
      return <HostEvidence key={h.id} host={h} data={data} percent={percent}>
        <p>Detected / budget / charged · CPU mCPU, RAM and disk MiB</p>
        {["cpu_millis","ram_mib","disk_mib"].map(k=><p key={k}>{k.replace("_"," ")} · {h.detected?.[k]??"—"} / {k==="disk_mib"&&!h.budget[k]?"uncapped":h.budget[k]} / {h.allocated[k]??"—"}
          {h.detected?.[k]>=h.budget[k]&&h.budget[k]>0&&" · "+(h.detected[k]-h.budget[k])+" outside budget"}</p>)}
        <p>Writer warning floor · {data.incidents?.free_percent?data.incidents.free_percent+"% free":"unknown"} · local display threshold {100-percent}% free.
          Host totals include held and prepared allocations. Capacity on different paths can refer to one device.</p>
        <p>Routes requiring review · {options.filter(o=>o.id===h.id).map(o=>[o.repo.repository_id,o.p.pool_id,o.p.size_profile].join(" / ")).join(", ")||"No confirmed mapping"}</p>
        <p>Prepared stock by pool · {data.fleet_summary?.preparations?.filter(x=>x.host===h.id).map(x=>x.pool+" × "+x.confirmed).join(", ")||"Unknown"}. Image bytes require separate evidence.</p>
        <p>Root free KiB · {readings(samples?.at(-1)?.os,Date.now()).length?samples.at(-1).os.available_root_kib??"Unknown":"Unknown"}. Unexplained filesystem growth has no verified owner.</p>
        {!rows.length&&<p>Verify runner filesystem monitoring before relying on free space.</p>}
        {rows.map(d=><p key={d.pool}>{d.pool} · {d.state==="current"?String(d.availableBytes)+" bytes and "+d.availableInodes+" inodes free at "+clock(d.observed)+". Review below "+(100-percent)+"% free. Check prepared and held originals before investigating other growth.":"Stale reading. Inspect the monitor."}</p>)}
        {rows.map(d=><Pressure key={d.pool} host={h} reading={d} report={data.incidents}/>)}
        <p>{trend?"Root growth at recent pace · "+Math.round(trend.remaining/60000)+" minutes to saturation. Last prediction error "+Math.round(trend.error)+" KiB.":"No reliable root growth estimate. Collect consecutive increasing readings."}</p>
      </HostEvidence>;
    })}
  </article>;
}

function Impact({scopes,readRepositoryLifecycle,readHostLifecycle,hosts,scaling,options,activity,data}){
  const [prior,restore]=useState([]);
  const [external,recordExternal]=useState({});
  const [excluded,setExcluded]=useState([]);
  const [removed,setRemoved]=useState("");
  const selected=options.filter(o=>o.repo.repository_id===removed||excluded.includes(o.id));
  const groupIDs=new Set(selected.flatMap(o=>o.groups.map(g=>g.id)));
  const siblings=options.filter(o=>o.repo.repository_id!==removed&&!excluded.includes(o.id)&&o.groups.some(g=>groupIDs.has(g.id)));
  const waits=data.fleet_summary?.recent_waits||[];
  const affected=selected.map(o=>({pool:o.p.pool_id,repository:o.repo.repository_id,host:o.id,group:o.groups.map(g=>g.name),
    preparation:data.fleet_summary?.dir_preparations?.find(p=>p.pool===o.p.pool_id&&p.host===o.id)?.state||o.p.preparation_state||"unobserved",charged:o.p.live_allocated_runners,
    queue:activity?.rows.filter(j=>j.state==="queued"&&matchWait(j,waits,activity.rows).some(w=>w.pool===o.p.pool_id&&w.host===o.id)).map(j=>j.job),
    impact:drainImpact(o,options,excluded,removed,scopes,scaling,data.fleet_summary)}));
  const report={observed_at:data.observed_at,affected:affected.map(({queue,...route})=>({...route,linked_waits:queue?.length})),stop:"Cancel if inventory changes, any original is uncertain or alternate routing is unverified."};
  return <details id="withdrawal" className="daily-card"><summary>Maintenance and repository removal preview</summary>
    <p>Model overlapping server withdrawals or one repository removal. No jobs move. Confirm any alternate with the writer.</p>
    {hosts.map(h=><label key={h.id}><input type="checkbox" checked={excluded.includes(h.id)} onChange={e=>setExcluded(e.target.checked?[...excluded,h.id]:excluded.filter(id=>id!==h.id))}/> {h.id} · {h.mode} · {h.budget.runners} configured slots · {h.allocated.runners} charged · {h.runner_states?.idle??"?"} idle · {h.runner_states?.retiring??"?"} retiring</label>)}
    <label>Repository to remove <select value={removed} onChange={e=>setRemoved(e.target.value)}><option value="">None</option>
      {scaling?.repositories?.map(r=><option key={r.repository_id} value={r.repository_id}>{r.name||r.repository_id}</option>)}</select></label>
    {!scaling&&<a href="#scaling-limits">Read route membership first</a>}
    {(excluded.length>0||removed||prior.length>0)&&<p>Each check reads current controller obligations. A saved receipt applies only to its original. Recheck idle registrations and native cleanup separately.</p>}
    {hosts.filter(h=>excluded.includes(h.id)||selected.some(o=>o.id===h.id)).map(h=>{
      const counts=h.runner_states, preparations=data.fleet_summary?.dir_preparations?.filter(p=>p.host===h.id);
      const running=data.fleet_summary?.recent_lanes?.filter(l=>l.host===h.id&&!matchedRelease(l));
      return <article key={h.id}><h4>{h.id} · {h.new_claims_paused?"New claims held":"Verify claims"} · {h.mode==="draining"?"Drain requested":"No drain request shown"}</h4>
        <p>Active {counts?.active??"unknown"} · registered idle {counts?.idle??"unknown"} · provisioning {counts?.provisioning??"unknown"} · retiring {counts?.retiring??"unknown"} · held {counts?.held??"unknown"} · reserved {counts?.reserved??"unknown"} · other {counts?.other??"unknown"}</p>
        <p>Unregistered preparations · {preparations?.map(p=>p.pool+" "+p.state+" ("+p.confirmed+" confirmed, "+p.held+" held)").join(", ")||(preparations?"none reported":"unknown")}</p>
        <p>Recent originals · {running?.map(l=>l.workflow_id+" / "+l.job_id+" "+(l.state==="released"?"release unresolved":l.state)).join(", ")||"verify full inventory"}</p>
        <DrainTimeline host={h} preparations={preparations}/>
        <p>Arrival during pause · {counts?.idle>0?"Registered idle runners can still accept work. Drain them in GARM.":"Check pending registrations and new arrivals."} A late or missing retirement receipt leaves the original unresolved. Check the writer and native inventory before maintenance.</p>
      </article>;
    })}
    {affected.map((r,i)=><p key={i}>{r.repository} · {r.pool} on {r.host||"unassigned"} · {r.group.join(", ")} · {r.charged} pool charges · preparation {r.preparation}
      {" · "}linked waits {r.queue?.join(", ")||"unknown"} · workflows {r.impact.workflows.join(", ")||"unknown"} · route slots at risk {r.impact.lost??"unknown"} · {r.impact.remaining.length?"Commissioned candidates "+r.impact.remaining.map(v=>v.host+" / "+v.pool+" up to "+v.slots+" slots").join(", ")+". Verify workflow eligibility and shared ceilings.":"No verified alternative. Keep this route at risk."}</p>)}
    {selected.length>0&&<details><summary>Remaining routes in shared groups · {siblings.length}</summary>
      {siblings.map((o,i)=><p key={i}>{o.repo.name||o.repo.repository_id} · {o.p.pool_id} · {o.id||"No server"} · {o.fit>0?"Fits by budget. Confirm commissioned placement.":o.reasons.join(" · ")}</p>)}
      <p>Review each candidate with the writer before withdrawal. These routes can share headroom.</p></details>}
    {prior.length>0&&<p>Re-saving retains earlier routes and originals, even if absent. Discard the saved plan and reload to start a separate review.</p>}
    {[...new Set([removed,...prior.map(r=>r.repository)].filter(Boolean))].map(id=><label key={id}>External removal report for {id} · local note only, never clears an obligation
      <select value={external[id]||""} onChange={e=>recordExternal({...external,[id]:e.target.value})}>
        <option value="">Unconfirmed</option><option value="requested">Requested</option><option value="reported">Owner reports removal · verify native readback</option>
      </select></label>)}
    <PrivatePlan kind="withdrawal" selection={affected.length||prior.length?[{excluded,removed,external,at:data.observed_at,routes:retainRoutes(prior,report.affected,data.fleet_summary?.recent_lanes)}]:[]} disabled={!scaling} onResume={([previous])=>{
      restore(previous.routes);recordExternal(previous.external||{})
      setExcluded(previous.excluded.filter(id=>hosts.some(h=>h.id===id)))
      setRemoved(scaling.repositories.some(r=>r.repository_id===previous.removed)?previous.removed:"")
      return "Prior selection from "+previous.at+". Check changed membership and current inventory before continuing."
    }}/>
    {[...new Set([removed,...prior.map(r=>r.repository)].filter(Boolean))].map(id=>
      <WithdrawalReadback key={"repo-"+id} kind="repository" id={id} revision={scaling?.broker_policy_revision} snapshot={data} read={readRepositoryLifecycle}/>)}
    {[...new Set([...excluded,...affected.map(r=>r.host),...prior.map(r=>r.host)].filter(Boolean))].map(id=>
      <WithdrawalReadback key={"host-"+id} kind="server" id={id} revision={data.policy_revision} snapshot={data} read={readHostLifecycle}/>)}
    {prior.map((r,i)=>{
      const now=options.find(o=>o.id===r.host&&o.p.pool_id===r.pool&&o.repo.repository_id===r.repository)
      const host=hosts.find(h=>h.id===r.host)
      const lanes=compareOriginals(r,data.fleet_summary?.recent_lanes)
      return <article key={i}><strong>{r.host} / {r.pool}</strong> · {r.charged} previously charged · {!scaling?"Read saved limits to check this route.":!now?"Route absent. Verify detachment and native cleanup separately.":!host?.observation_fresh?"Refresh inventory":now.p.live_allocated_runners||host.runner_states?.held||host.runner_states?.idle?"Outstanding charges or registrations. Review originals.":"Verify zero holdings with the writer and stock GARM."}
        {!r.originals&&<small>Earlier original requests unavailable. Check the original inventory.</small>}
        {lanes.map(l=><small key={l.request_key}>Job {l.job_id} · {l.added?"Newly observed":"Saved original"} · {l.state} · {l.release||"No matched retirement receipt"} · {l.request_key}</small>)}
      </article>
    })}
    <p>Jobs without a recorded route remain unattributed. Pause, drain registered idle runners and reconcile every original before detaching. Check sibling pools and complete native removal separately. {report.stop}</p>
    <button type="button" className="quiet" disabled={!affected.length} onClick={()=>downloadHistory("impact.json",report)}>Export impact review</button>
  </details>;
}

export function Daily({scopes,onHandoff,readRepositoryLifecycle,readHostLifecycle,refresh,data,hosts,activity,scaling,read,settings,interrupted,history,cycle=0}){
  const review=useWorkflowReview();
  const [phase,setPhase]=useState("queued");
  const jobs=activity?.rows||[];
  const queued=jobs.filter(j=>j.state==="queued");
  const oldest=queued[0];
  const complete=hosts.length>0&&hosts.every(completeRunnerStates);
  const held=complete?hosts.reduce((n,h)=>n+h.runner_states.held,0):null;
  const healthy=hosts.filter(h=>h.backend_binding_status==="bound_observation"&&h.observation_fresh&&h.last_observed_healthy).length;
  const alerts=hosts.flatMap(h=>(h.diskRows||[]).flatMap(d=>d.state==="current"?["Bytes","Inodes"].filter(k=>d["available"+k]*100n<=d["total"+k]*BigInt(100-settings.percent)).map(k=>h.id+" · "+d.pool+" · "+(k==="Inodes"?"Inode":"Byte")+" pressure"):[]));
  const routesNow=routes(data,scaling,hosts,Date.now());
  const [view,choose]=useState({});
  const options=routesNow.map(o=>{
    const ages=(data.fleet_summary?.recent_waits||[]).filter(w=>w.host===o.id&&w.pool===o.p.pool_id&&w.repository_id===o.repo.repository_id)
      .map(w=>(Date.parse(data.observed_at)-Date.parse(w.observed_at))/60000).filter(n=>n>=0);
    return {...o,waitAgeMinutes:Math.min(...ages)};
  });
  const visible=options.filter(o=>matchesRoute(o,view));
  const [shown,jobNav]=usePage(jobs.filter(j=>j.state===phase),"jobs",phase);
  const waits=data.fleet_summary?.recent_waits;
  const status=activity?(fresh(activity.observed_at)?"Observed subset · ":"Old or unverified subset · ")+clock(activity.observed_at):history?"Load workflow observations":"Timing source unavailable";
  const unusual=(data.incidents?.rows||[]).filter(r=>r.workload&&!r.recovered);
  const counts=[["Queued in sample",activity?.queued||null,"daily-jobs",()=>setPhase("queued")],["Running in sample",activity?.running||null,"daily-jobs",()=>setPhase("running")],
    ["Longest reported wait",oldest?.span?elapsed(oldest.span):null,"daily-jobs",()=>setPhase("queued")],
    ["Health checks",healthy+" / "+hosts.length,"daily-servers"],["Charged / configured",data.global.allocated.runners+" / "+data.global.budget.runners,"daily-servers"],
    ["Held",held,"daily-held"]];
  return <section id="daily" aria-label="Daily operations">
    <div className="daily-title"><span>{data.fleet_console?"Active fleet console":"Management console"} · {typeof window==="undefined"||["localhost","127.0.0.1","[::1]"].includes(window.location.hostname)?"local":window.location.host} · revision {data.policy_revision?.slice(0,8)??"unknown"}</span>
      <a href={history?"#ci-health":"#jobs"}>{status}</a></div>
    <div className="daily-counts">{counts.map(([label,n,id,fn])=><a key={String(label)} href={"#"+id} onClick={typeof fn==="function"?fn:undefined}>{label}<b>{n??"—"}</b></a>)}</div>
    <p>Ledger at {clock(data.observed_at)} · — indicates no positive job observation or missing data. <a href="#daily-routes">Usable routes by profile</a></p>
    <p>Uncharged global budget · {["cpu_millis","ram_mib","disk_mib"].map((k,i)=>{
      const limit=data.global.budget[k], charged=data.global.allocated[k];
      return [i?" · ":"",["CPU ","RAM ","Disk "][i],limit>0&&Number.isFinite(charged)?Math.max(0,limit-charged).toLocaleString()+(i?" MiB":" mCPU"):"—"].join("");
    }).join("")}. Check host and profile fit before starting work. {data.observations_available&&<a href="#observation-review" onClick={()=>document.getElementById("observation-review")?.setAttribute("open","")}>Compare measured usage</a>}</p>
    {unusual.length>0&&<section className="daily-card"><strong>Workflow changes · {unusual.length} unresolved</strong>
      {unusual.slice(0,3).map(row=><p key={row.id}>{row.evidence||row.rule} {data.observations_available&&<JobEvidenceLink row={row}/>}</p>)}
      <a href="#incidents">Check incident history and freshness</a></section>}
    {(alerts.length>0||held||healthy<hosts.length||data.guarded_inventory_hold)?<a className="attention-strip" href="#fleet-attention">
      Review · {[...alerts,held?held+" held":null,healthy<hosts.length?"Check host observations":null,data.guarded_inventory_hold?"Inventory paused":null].filter(Boolean).join(" · ")} →</a>:null}
    <Incidents data={data} refresh={refresh}/>
    <div className="daily-grid">
      <article className="daily-card" id="daily-jobs" tabIndex={-1}>
        <div className="daily-title"><h2>{phase==="queued"?"Waiting for runners":"Running jobs"}</h2>
          <select aria-label="Job phase" value={phase} onChange={e=>setPhase(e.target.value)}><option value="queued">Queued</option><option value="running">Running</option></select></div>
        {phase==="queued"&&<ForecastReview/>}
        {!shown.length&&<p>{activity?"None reported in this observation. Other jobs may exist.":"No current job observation."} <a href="#jobs">Inspect job timing</a></p>}
        {jobNav}<div className="job-list">{shown.map(j=>{
          const decisions=matchWait(j,waits,jobs);
          return <div key={JSON.stringify(jobKey(j))}><strong>Job {j.job} · {elapsed(j.span)}</strong><small>{j.source} · repo {j.repo} / workflow {j.workflow} · run {j.run} #{j.attempt}</small>
            {phase==="queued"&&<JobForecast identity={j}/>}
            {phase==="queued"&&review&&<button type="button" className="quiet" onClick={e=>review.investigate(j,e.currentTarget)}>Investigate job {j.job}</button>}
            {phase==="queued"&&data.observations_available&&<a href="#observation-review" onClick={()=>window.dispatchEvent(new CustomEvent("review-observations",{detail:{repository:j.repo,job_id:j.job,workflow:j.workflow,run_id:j.run,attempt:j.attempt}}))}>Review scheduling evidence for job {j.job}</a>}
            {phase==="queued"&&(!decisions.length?<p>Cause unverified. <a href="#scaling-limits">Check workflow authorization, pool availability and priority.</a></p>:
              decisions.map(w=>{
                const route=options.find(o=>o.id===w.host&&o.p.pool_id===w.pool&&o.repo.repository_id===j.repo)
                return <div key={w.operation_id}><p>{w.host} · {clock(w.observed_at)} · {describeWait(w.reason)} <a href={"#wait-"+w.operation_id} onClick={()=>{const el=document.getElementById("wait-"+w.operation_id);if(el instanceof HTMLDetailsElement)el.open=true}}>Check recorded decision</a></p>
                <details><summary>Check current constraints</summary>
                  {route?<p>{route.p.size_profile||"Unknown profile"} · {route.repo.live_allocated_runners} of {route.repo.controller_max_runners} repository slots charged · weight {route.repo.controller_weight??"unknown"} · {route.fit===null?route.reasons.join(" · "):"Budget fits up to "+route.fit+". Verify approval and demand."}</p>:<p>No current matching pool and host. Refresh capacity and verify registration.</p>}
                  <a href="#broker-policy">Compare priority and queue order</a>
                </details></div>
              }))}</div>;
        })}</div>
        <a href="#daily">Back to fleet counts</a><p>Selected jobs only. ≥ indicates a minimum wait. Writer decisions may predate this snapshot.</p>
      </article>
      <ServerMetrics options={options} cycle={cycle} data={data} hosts={hosts} read={read} interrupted={interrupted} percent={settings.percent}/>
      <article className="daily-card" id="daily-routes" tabIndex={-1}><div className="daily-title"><h2>Repository capacity</h2><a href="#scaling-limits">{scaling?"Check limits":"Load limits"}</a></div>
        {!scaling&&<p>Load the scaling summary to compare charges and profile limits.</p>}
        {scaling&&<FleetViews options={options} value={view} onChange={choose}/>}
        {scaling?.repositories?.filter(r=>!Object.values(view).some(Boolean)||visible.some(o=>o.repo===r)).map(r=><div key={r.repository_id} className="route-row"><strong>{r.owner?r.owner+"/"+r.name:r.repository_id}</strong> · {r.live_allocated_runners} / {r.controller_max_runners} charged
          {!r.pools?.length&&<small>No mapped pools. Verify enrollment.</small>}
          {visible.filter(o=>o.repo===r).map((o,i)=><small key={i}>{o.p.size_profile||"Size unknown"} · {o.id||"No server"} · {o.fit===null?o.reasons.join(" · "):"up to "+o.fit+" additional by budget"} {onHandoff&&o.p.size_profile_sequence!=null&&<button className="route-link" type="button" onClick={e=>onHandoff({pool:o.p.pool_id,repository:r.repository_id,element:e.currentTarget,profile:o.p.size_profile,revision:o.p.size_profile_sequence})}>Check pool across consoles</button>}</small>)}</div>)}
        <a href="#daily">Back to fleet counts</a>
        <details><summary>How much can start?</summary><p>Each estimate fits one runner size against the remaining budget for that route. Routes share resources, so adding the estimates overstates capacity. Only a fresh writer decision confirms admission.</p></details>
      </article>
      <article className="daily-card"><h2>Recent changes</h2>
        {[...data.events].sort((a,b)=>b.sequence-a.sequence).slice(0,4).map(e=><p key={e.sequence}>{clock(e.at)} · {e.kind.replaceAll("_"," ")} {e.host}</p>)}
        {!data.events.length&&<p>No changes included.</p>}<a href="#events">Review audit history</a>
        <details><summary>Configuration activity</summary>
          <p>Snapshot revision {data.policy_revision?.slice(0,12)??"unknown"} · saved policy {scaling?.broker_policy_revision??"unread"}. Recent audit events only. Check original receipts for outcomes.</p>
          {[...data.events].filter(e=>/policy|config|enroll|host_mode|group|profile|budget/.test(e.kind)).sort((a,b)=>b.sequence-a.sequence)
            .map(e=><p key={e.sequence}>#{e.sequence} · {new Date(e.at).toLocaleString()} · {e.kind.replaceAll("_"," ")} {e.host}</p>)}
        </details>
        <h3>Observed completions</h3>
        {activity?.trend?.length?<div className="spark">{activity.trend.map(([day,n])=><div key={day}>{day} UTC <progress value={n} max={Math.max(...activity.trend.map(t=>t[1]))}/> {n}</div>)}</div>:<p>Load timing to inspect completed jobs.</p>}
        <a href="#analytics">Compare workflow history</a>
      </article>
    </div>
    <Impact scopes={scopes} readRepositoryLifecycle={readRepositoryLifecycle} readHostLifecycle={readHostLifecycle} hosts={hosts} options={options} data={data} activity={activity} scaling={scaling}/>
  </section>;
}

import React,{useContext,useState} from "react";
import {axes,historyTrace,model,screen} from "./history-replay.js";
import {diskPeak} from "./resource-report.js";

import {ReplayHosts} from "./replay-context.jsx";
export {ReplayHosts};
const whole=v=>v===""?NaN:Number(v);
const seconds=v=>v===undefined?"—":v.toFixed(1);
export function Replay({jobs}){
  const hosts=useContext(ReplayHosts);
  const [id,setId]=useState("");
  const host=hosts.find(h=>h.id===id);
  return <details><summary>Replay mixed workloads</summary>
    <p>Model finished jobs on their original server against its configured budget today. This isolated comparison assumes empty slots initially, fixed execution time and no other demand. It cannot establish current spare capacity or historical policy.</p>
    <label>Original server <select value={host?id:""} onChange={e=>setId(e.target.value)}><option value="">Choose a server</option>
      {hosts.map(h=><option key={h.id}>{h.id}</option>)}</select></label>
    {host?<Scenario key={id} jobs={jobs} host={host}/>:<p>Requires a fleet overview and recorded assignments on the same console.</p>}
  </details>;
}

function Scenario({jobs,host}){
  const [values,set]=useState({repo:"",profile:"",cap:"",ceiling:"",size:"",cold:"0",ready:"0",spare:"",cost:""});
  const [extra,clone]=useState(false),[lower,useBounds]=useState(false),[retain,charge]=useState(false);
  const trace=historyTrace(jobs,host.id,lower);
  const sizes=[...new Set(trace.map(j=>j.profile))],repos=[...new Set(trace.map(j=>j.repo))];
  const budget=axes.map(k=>host.budget[k]-(retain?host.allocated[k]:0));
  const baseline={cap:budget[3],groupCap:budget[3],cold:whole(values.cold)};
  const priority=values.repo,profile=values.profile;
  const resize=profile&&values.size?{profile,size:trace.find(j=>j.profile===values.size)?.size}:null;
  const spare=values.spare?{profile,repo:priority}:null;
  const opts={...baseline,clone:extra,priority,cap:values.cap===""?budget[3]*(extra?2:1):whole(values.cap),
    groupCap:values.ceiling===""?budget[3]:whole(values.ceiling),resize,standby:spare,ready:whole(values.ready)};
  const valid=host.budget.disk_mib>0&&(!resize||resize.size)&&(!priority||repos.includes(priority))&&
    (!profile||sizes.includes(profile))&&(!values.size||profile)&&(!values.cap||priority)&&(!spare||priority&&profile);
  const before=valid?model(trace,budget,baseline):null,after=valid?model(trace,budget,opts):null;
  const field=(key,title,items=null)=><label>{title} {items?<select value={values[key]} onChange={e=>set({...values,[key]:e.target.value})}>
    <option value="">None</option>{items.map(i=><option key={i}>{i}</option>)}</select>:
    <input type="number" min="0" value={values[key]} onChange={e=>set({...values,[key]:e.target.value})}/>}</label>;
  return <>
    <label><input type="checkbox" checked={lower} onChange={e=>useBounds(e.target.checked)}/> Include first queue sightings as late arrivals</label>
    <label><input type="checkbox" checked={retain} onChange={e=>charge(e.target.checked)}/> Hold today's charges on this budget throughout</label>
    <p>{trace.length} of {jobs.length} jobs eligible · {trace.filter(j=>!j.exact).length} lower bounds. Budget per server {budget.join(" / ")} mCPU / RAM MiB / disk MiB / slots.</p>
    {field("repo","Prefer repository",repos)}{field("cap","Preferred repository cap")}{field("ceiling","Shared slot ceiling")}
    <p>Oldest first after 30 minutes. Blank shared ceiling keeps the original slot count even with an extra server. Profile choices show name, revision, mCPU, RAM and disk MiB.</p>
    {field("profile","Original size",sizes)}{field("size","Model replacement size",sizes)}
    <label><input type="checkbox" checked={extra} onChange={e=>clone(e.target.checked)}/> Assume one equally budgeted additional server with compatible routes</label>
    {field("cost","Indicative monthly cost per server")}
    {field("cold","Cold seconds")}{field("spare","Assume one compatible spare for the preferred repository and original size",["Guarded unregistered preparation","Separate stock eligible idle"])}
    {field("ready","Seconds from spare to execution")}
    <p>The spare continuously reserves one size on the first host and is immediately replaced after use. Registered idle is unsupported on guarded pools. Both latency inputs are assumptions. No settings change.</p>
    {!before||!after?<p>Check the selection, positive disk budget, timings and eligible jobs. Unmatched routes or insufficient evidence prevent replay.</p>:<>
      {[before,after].map((result,i)=><section key={i}><h4>{i?"Proposed":"Reference"}</h4>
        <p>{result.completed} completed · {result.unserved} unserved · {result.warm} spare starts · {result.utilization===null?"unknown":(100*result.utilization).toFixed(1)+"%"} execution slot utilization · contention {result.blocks.join(", ")||"none"} · monthly cost {values.cost!==""&&Number(values.cost)>=0?(Number(values.cost)*(i&&extra?2:1)).toFixed(2):"unknown"}</p>
        {result.byRepo.map(r=><p key={r.repo}>{r.repo} · {r.count} served / {r.unserved} unserved · median / P95 / worst wait in seconds {seconds(r.median)} / {seconds(r.tail)} / {seconds(r.worst)}</p>)}</section>)}
      {resize&&<><h4>Sampled peak review</h4>
        {screen(trace,profile,resize.size,diskPeak).map((r,i)=><p key={i}>{i?"Later holdout":"Earlier sample"} · {r.total} jobs · {r.risk} failed or reached a proposed limit · {r.unknown} insufficient coverage</p>)}
        <p>Any risk warrants review. No smaller profile recommendation without verified comparable workflow revisions, matrix legs and sustained counter coverage.</p></>}
      <p>Other groups, dynamic routing, retirement delays and jobs without execution intervals are outside this model. Confirm limits and eligibility separately.</p>
    </>}
  </>;
}

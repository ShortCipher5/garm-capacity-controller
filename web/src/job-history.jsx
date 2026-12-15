import React,{useState} from "react";
import {cpuTime,diskPeak} from "./resource-report.js";

const identity=j=>[j.source,j.repository_id,j.workflow_id,j.run_id,j.attempt,j.job_id].join(" / ");
const dimensions=["repository_id","workflow_id","profile","server","group_id"];
const metrics={
  "CPU seconds":j=>Number(cpuTime(j))/1e9,
  "Peak RAM MiB":j=>Number(j.measured?.ram?.sample_peak_bytes)/1048576,
  "Mean RAM MiB":j=>Number(j.measured?.ram?.mean_bytes)/1048576,
  "Peak storage MiB":j=>Number(diskPeak(j))/1048576,
  "Execution seconds":j=>Number(j.execution_ns)/1e9,
  "Queue seconds":j=>j.queue?.basis==="observed_endpoints"?Number(j.queue.nanoseconds)/1e9:NaN
};
function series(j,field){
  const key=j[field];
  if(!key)return "Unknown";
  if(field==="workflow_id")return [j.source,j.repository_id,key].join("/");
  if(field==="repository_id")return j.source+"/"+key;
  if(field==="profile")return key+" revision "+j.revision;
  return key;
}

export function JobHistory({jobs,duration}){
  const [selected,setSelected]=useState("");
  const [dimension,setDimension]=useState("repository_id");
  const [metric,setMetric]=useState("CPU seconds");
  const [scope,setScope]=useState("");
  const scoped=jobs.filter(j=>!scope||series(j,dimension)===scope);
  const current=scoped.find(j=>identity(j)===selected)||scoped[0];
  const rows=scoped.map(j=>({j,at:j.completed_at||j.observed_at||j.assignment_observed_at,value:metrics[metric](j)}))
    .filter(r=>!r.j.assignment_conflict&&Number.isFinite(r.value)&&Number.isFinite(Date.parse(r.at)))
    .sort((a,b)=>Date.parse(a.at)-Date.parse(b.at));
  const peak=Math.max(1,...rows.map(r=>r.value));
  const events=current?.timeline||{};
  const labels=[
    ["Original workflow arrival",null],["Job queued",events.queued_at],["First seen waiting",events.first_queued_observed_at],
    ["Shared slot reserved",events.lane_reserved],["Allocation bound",events.placement],["Create authorized",events.create_authorized],["Created guest observed",events.created_observed],
    ["Start authorized",events.start_authorized],["Started process observed",events.started_observed],["Guest boot complete",null],
    ["Stock registration observed",events.registration_observed],["Assignment observed",events.assignment_observed],
    ["Execution began",current?.started_at],["Execution completed",current?.completed_at],
    ["Delete authorized",events.delete_authorized],["Original process retired",events.process_retired],
    ["Deletion recorded",events.delete_observed],["Capacity released",events.released]
  ];
  return <details className="job-history"><summary>Job evidence and resource trends</summary>
    <label>Compare observations by <select value={dimension} onChange={e=>{setDimension(e.target.value);setScope("");}}>
      {dimensions.map((k,i)=><option key={k} value={k}>{["Repository","Workflow","Profile revision","Server","Original group"][i]}</option>)}</select></label>
    <label>Include series <select value={scope} onChange={e=>setScope(e.target.value)}><option value="">All</option>
      {[...new Set(jobs.map(j=>series(j,dimension)))].map(k=><option key={k}>{k}</option>)}</select></label>
    <label>Measured value <select value={metric} onChange={e=>setMetric(e.target.value)}>{Object.keys(metrics).map(k=><option key={k}>{k}</option>)}</select></label>
    <p>{rows.length} of {scoped.length} jobs with measurements. Ordered by completion or last observation. Select a bar to inspect the original. CPU covers sampled intervals only.</p>
    <div className="history-bars">{rows.map(({j,at,value})=><button type="button" className="quiet" key={identity(j)} aria-pressed={j===current} onClick={()=>setSelected(identity(j))}>
      <span>{at.slice(0,16)} UTC · {series(j,dimension)} · job {j.job_id}</span><progress value={value} max={peak}/>{value.toFixed(2)}</button>)}</div>
    <label>Source / repository / workflow / run / attempt / job <select value={current?identity(current):""} onChange={e=>setSelected(e.target.value)}>
      {scoped.map(j=><option key={identity(j)}>{identity(j)}</option>)}</select></label>
    {current?<><p>Runner {current.runner_id||"unknown"} · {current.server||"server unknown"} · {series(current,"profile")} · group {current.group_id||"unknown"}</p>
      <p>Queue {current.queue?(current.queue.basis==="observed_endpoints"?"":"at least ")+duration(current.queue.nanoseconds):"unknown"} · Job creation to start {current.creation_to_start?duration(current.creation_to_start.nanoseconds):"unknown"}</p>
      <p>Stage order only. Observations can arrive late, including registration before boot. Authorizations do not establish execution. Unknown times have no matching evidence.</p>
      <dl>{labels.map(([label,t])=><React.Fragment key={label}><dt>{label}</dt><dd>{t||"Unknown"}</dd></React.Fragment>)}</dl>
      {current.measured&&<p>Counter samples {current.first_sample_at} to {current.last_sample_at}. CPU coverage {current.measured.cpu?duration(current.measured.cpu.covered_ns):"unknown"}. RAM coverage {current.measured.ram?.covered_ns?duration(current.measured.ram.covered_ns):"unknown"}.</p>}
    </>:<p>No matching observations. Review the filters.</p>}
  </details>;
}

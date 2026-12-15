import React, {useState} from "react";
import {compareJobs, downloadHistory} from "./comparisons.js";

export function Comparisons({attempts, recorded, filter, duration, allowed, observed}) {
  const [scope,setScope] = useState("workflow");
  const [rank,setRank] = useState("total");
  const groups = compareJobs(attempts,recorded,filter,scope==="workflow");
  const score = g => (rank==="total" ? g.total : g[rank].p95) ?? -1n;
  groups.sort((a,b)=>score(a)>score(b) ? -1 : score(a)<score(b) ? 1 : a.key.localeCompare(b.key));
  const time = n => n === undefined ? "—" : duration(n);
  return <section aria-label="Workload comparison">
    <h3>Compare observed workloads</h3>
    <label>Group by <select value={scope} onChange={e=>setScope(e.target.value)}>
      <option value="workflow">Workflow</option><option value="repository">Repository</option>
    </select></label>{" "}
    <label>Highest first <select value={rank} onChange={e=>setRank(e.target.value)}>
      <option value="total">Runner time</option><option value="execution">Execution P95</option><option value="queue">Queue P95</option>
    </select></label>
    {!groups.length ? <p>No matching detail. Check filters or load a fresh observation.</p> :
      <div className="table-wrap"><table aria-label="Filtered workload comparison">
        <thead><tr>{["Source / repository"+(scope==="workflow"?" / workflow":""),"Runs / attempts","Jobs","Runner time","Execution P95","Queue P95","Failed / cancelled","Measured CPU"].map(label=><th key={label}>{label}</th>)}</tr></thead>
        <tbody>{groups.map(g=><tr key={g.key}><th scope="row">{g.key}</th><td>{g.runs} / {g.attempts}</td><td>{g.jobs.length}</td>
          <td>{time(g.total)}</td><td>{time(g.execution.p95)} <small>({g.execution.count})</small></td>
          <td>{time(g.queue.p95)} <small>({g.queue.count})</small></td>
          <td>{g.failure} / {g.cancelled} <small>({g.known})</small></td><td>{g.cpu} <small>({g.coverage})</small></td>
        </tr>)}</tbody></table></div>}
    <p className="muted">Filtered detail only. Counts in parentheses show contributing jobs. Runner time sums execution across jobs, including parallel jobs. Missing values appear as —.</p>
    <details><summary>Coverage and interpretation</summary>
      <p>Runs count once across retries. P95 uses nearest rank and excludes lower bounds. Rates use jobs with known outcomes. Failure excludes timeout and cancellation. CPU compares measured use with assigned CPU over covered intervals only. Conflicting assignment timings or results are excluded from CPU comparisons.</p>
      <p>Provisioning duration and exact idle time need paired lifecycle events. Queue wait and creation to start cannot supply these. See Servers for sampled runner states and physical measurements.</p>
    </details>
    {allowed && groups.some(g=>g.jobs.length>0) && <>
      <button type="button" className="quiet" onClick={()=>{
        if (allowed()) downloadHistory("filtered-jobs.json",{observed_at:observed,coverage:"filtered detail only",jobs:groups.flatMap(g=>g.jobs)});
      }}>Export filtered jobs (JSON)</button>
      <small> Includes IDs and recorded measurements. Protect the file after this view expires.</small>
    </>}
  </section>;
}

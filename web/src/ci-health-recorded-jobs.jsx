import React from "react";
import {ResourceUsage} from "./ci-health-resource-usage.jsx";
import {ciJobKey} from "./ci-health-client.js";
import {matchesWorkflow} from "./ci-health-filters.js";

export function recordedTiming(rows) {
  const groups = new Map();
  for (const j of rows) {
    const retry = j.attempt === "1" ? "Initial" : "Retry";
    const key = [j.source,j.repository_id,j.workflow_id,j.profile ?? "",j.revision ?? "",retry].join(":");
    if (!groups.has(key)) groups.set(key,{key, job:j, retry, observed:0, samples:[]});
    const g = groups.get(key);
    g.observed++;
    if (j.execution) g.samples.push(BigInt(j.execution.nanoseconds));
  }
  return [...groups.values()].map(g => {
    const times = g.samples.sort((a,b) => a < b ? -1 : a > b ? 1 : 0);
    const n = times.length;
    return {...g, count:n, mean:n && times.reduce((a,b)=>a+b,0n)/BigInt(n),
      p50:n && times[Math.ceil(n*0.5)-1], p95:n && times[Math.ceil(n*0.95)-1]};
  });
}

export function RecordedJobs({view, filter, durationText, openJob, openRun}) {
  const rows = view.jobs.filter(j => {
    const day = j.observed_at.slice(0, 10);
    return matchesWorkflow(j, filter) && (!filter.from || day >= filter.from) && (!filter.to || day <= filter.to) &&
      (!filter.profile || filter.profile === j.profile) && (!filter.server || filter.server === j.server);
  }).sort((a,b) => Date.parse(b.observed_at) - Date.parse(a.observed_at));
  return <section aria-label="Recorded runner assignments"><h3>Recorded runner assignments</h3>
    <p className="muted">Includes assignments observed by this writer in the past 30 days for workflows confirmed in the current read.
      The server, runner registration and resource reservation belong to the original job.
      CPU and memory readings include runner overhead. Disk measurements are unavailable for this source.</p>
    {view.selection_limited && <p className="muted">Additional assignments exceeded the display limit.</p>}
    {!rows.length ? <p role="status">No recorded assignments match these filters.</p> :
      <div className="table-wrap"><table><thead><tr>{["Workflow and repository", "Run and attempt", "Job", "Last observed (UTC)", "Last recorded status",
        "Server and runner", "Runner size", "Reserved resources", "Measured resources", "Execution", "GitHub"].map(s => <th key={s} scope="col">{s}</th>)}</tr></thead>
        <tbody>{rows.map(j => <tr key={ciJobKey(j,j.job_id)}>
          <td>{j.workflow_id} · repository {j.repository_id} · {j.source}</td><td>{j.run_id} · attempt {j.attempt}</td><th scope="row">{j.job_id}</th>
          <td><time dateTime={j.observed_at}>{j.observed_at.replace("T"," ").replace("Z"," UTC")}</time></td>
          <td>{j.completed_at ? "Completed" : "Assigned when observed"}</td><td>{j.server} · runner {j.runner_id}</td>
          <td>{j.profile ? j.profile+" · revision "+j.revision : "Unavailable"}</td>
          <td>{j.allocated_millicpu} mCPU · {j.allocated_ram_mib} MiB RAM · {j.allocated_disk_mib} MiB disk</td>
          <td>{j.measured_runner_allocation ? <details><summary>CPU and memory</summary><dl><ResourceUsage retained allocation usage={{
            state: "partial", as_of:j.observed_at, measured:j.measured_runner_allocation
          }}/></dl></details> : "Unavailable"}</td>
          <td>{j.execution ? durationText(j.execution.nanoseconds) : "Unavailable"}</td>
          <td>{j.job_link_handle && openJob ? <button type="button" onClick={() => openJob(j,{id:j.job_id,job_link_handle:j.job_link_handle})}>Open job</button> : "Unavailable"}
          {j.run_link_handle && openRun && <button type="button" onClick={() => openRun(j,true)}>Open attempt</button>}</td>
        </tr>)}</tbody>
      </table></div>}
    {rows.length > 0 && <details><summary>Timing for these assignments</summary>
      <p className="muted">Pooled measured execution durations by repository, workflow, original profile revision and retry status. Job definitions and matrix legs can differ.</p>
      <div className="table-wrap"><table><thead><tr>{["Workflow", "Runner profile", "Attempt", "Jobs timed", "Mean", "P50", "P95"].map(label =>
        <th key={label} scope="col">{label}</th>)}</tr></thead><tbody>{recordedTiming(rows).map(g =>
          <tr key={g.key}><th scope="row">{g.job.workflow_id} · repository {g.job.repository_id} · {g.job.source}</th>
            <td>{g.job.profile ? g.job.profile+" · revision "+g.job.revision : "Unavailable"}</td>
            <td>{g.retry}</td><td>{g.count} of {g.observed}</td>
            {[g.mean,g.p50,g.p95].map((n,i) => <td key={i}>{g.count ? durationText(n) : "Unavailable"}</td>)}</tr>)}</tbody></table></div>
    </details>}
  </section>;
}

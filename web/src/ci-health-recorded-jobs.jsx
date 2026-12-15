import React, {useState} from "react";
import {assignmentMetrics, assignmentStats, weeklyAssignments} from "./ci-health-assignment-trends.js";
import {ciByteText} from "./ci-health-usage.js";
import {reviewRecordedRunnerSizing} from "./ci-health-runner-sizing.js";
import {ResourceUsage} from "./ci-health-resource-usage.jsx";
import {ciJobKey} from "./ci-health-client.js";
import {matchesAttempt, matchesJob} from "./ci-health-filters.js";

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
  return [...groups.values()].map(g => ({...g, ...assignmentStats(g.samples)}));
}

function WeeklyAssignments({rows, asOf, results, durationText}) {
  const [metric, setMetric] = useState("execution");
  const groups = weeklyAssignments(rows, asOf, metric);
  const format = n => n === undefined ? "Unavailable" :
    metric === "execution" ? durationText(n) : metric === "cpu" ? n + " mCPU" : ciByteText(n);
  return <details><summary>Compare weekly runner usage</summary>
    <p className="muted">Compares two consecutive seven-day periods ending at {asOf}, by last observation.
      Includes only filtered, completed assignments with a known profile revision. Display limits and filters can leave either period incomplete.
      These workflow totals can mix job definitions and matrix legs.</p>
    <label>Assignment metric <select value={metric} onChange={event => setMetric(event.target.value)}>
      {Object.entries(assignmentMetrics).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
    </select></label>
    <p className="muted">Counts show measured jobs out of completed assignments. CPU and disk I/O require at least 90% time coverage for that counter.
      Sampled peaks can miss spikes. Percentiles use nearest ranks. Results cover all completed assignments shown.</p>
    {!groups.length ? <p>No qualifying assignments in these periods.</p> :
      <div className="table-wrap"><table aria-label="Weekly assignment comparison"><thead><tr>
        {["Workflow", "Server and runner size", "Attempt", "Period", "Job results", "Measured", "Mean", "P50", "P95"].map(label =>
          <th key={label} scope="col">{label}</th>)}</tr></thead><tbody>
        {groups.flatMap(({key, job, retry, periods}) => periods.map(p =>
          <tr key={key+p.label}><th scope="row">{job.workflow_id} · repository {job.repository_id} · {job.source}</th>
            <td>{job.server} · {job.profile} · revision {job.revision}</td><td>{retry}</td><td>{p.label}</td>
            <td>{p.completed ? Array.from(p.outcomes, ([code, count]) => (results[code] ?? "Unknown") + " " + count).join(", ") : "No observations"}</td>
            <td>{p.count} of {p.completed}</td>
            {[p.mean,p.p50,p.p95].map((n,i) => <td key={i}>{format(n)}</td>)}</tr>))}
      </tbody></table></div>}
  </details>;
}

function RunnerSizingReview({job}) {
  const review = reviewRecordedRunnerSizing(job);
  return <section aria-label="Runner sizing review"><strong>Runner sizing review</strong>
    {review.length ? <><ul>{review.map(item => <li key={item.dimension}>Review the {item.dimension} limit for {job.profile} revision {job.revision}.
      This execution averaged {item.percent}% of its reservation across {item.coverage}% of the job window.</li>)}</ul>
      <p>Check the workload and server headroom before increasing this profile. A target size requires comparable executions.</p></> :
      <p>No sizing change advised from this execution. Review requires at least four samples across a minute-long job, with sustained use at or above 90% of its original reservation over at least 90% of the job window.</p>}
  </section>;
}

export function RecordedJobs({asOf, results, view, filter, durationText, openJob, openRun}) {
  const rows = view.jobs.filter(j => matchesAttempt(j, filter) && matchesJob(j.job_id, j, filter))
    .sort((a,b) => Date.parse(b.observed_at) - Date.parse(a.observed_at));
  return <section aria-label="Recorded runner assignments"><h3>Recorded runner assignments</h3>
    <p className="muted">Includes assignments observed by this writer in the past 30 days for workflows confirmed in the current read.
      Provisioning covers writer authorization of creation through authorization of start. Boot, registration and job assignment are excluded. The server, runner registration and resource reservation belong to the original job.
      CPU, memory and disk readings include runner overhead. Disk I/O and occupied volume appear only when bound to the original runner allocation; unsupported or unmeasured disk is never shown as zero.</p>
    {view.selection_limited && <p className="muted">Some assignments were omitted because the display limit was reached or their runner records conflict.</p>}
    {!rows.length ? <p role="status">No recorded assignments match these filters.</p> :
      <div className="table-wrap"><table><thead><tr>{["Workflow and repository", "Run and attempt", "Job", "Last observed (UTC)", "Last recorded status",
        "Server and runner", "Runner size", "Reserved resources", "Measured resources", "Provisioning phase", "Execution", "GitHub"].map(s => <th key={s} scope="col">{s}</th>)}</tr></thead>
        <tbody>{rows.map(j => <tr key={ciJobKey(j,j.job_id)}>
          <td>{j.workflow_id} · repository {j.repository_id} · {j.source}</td><td>{j.run_id} · attempt {j.attempt}</td><th scope="row">{j.job_id}</th>
          <td><time dateTime={j.observed_at}>{j.observed_at.replace("T"," ").replace("Z"," UTC")}</time></td>
          <td>{j.completed_at ? "Completed · " + (results[j.conclusion] ?? "Result unavailable") : "Assigned when observed"}</td><td>{j.server} · runner {j.runner_id}</td>
          <td>{j.profile ? j.profile+" · revision "+j.revision : "Unavailable"}</td>
          <td>{j.allocated_millicpu} mCPU · {j.allocated_ram_mib} MiB RAM · {j.allocated_disk_mib} MiB disk</td>
          <td>{j.measured_runner_allocation ? <details><summary>CPU, memory and disk</summary>
            <p>Sampled between <time dateTime={j.first_sample_at}>{j.first_sample_at}</time> and <time dateTime={j.last_sample_at}>{j.last_sample_at}</time>.</p>
            <dl><ResourceUsage retained allocation usage={{
            state: "partial", as_of:j.last_sample_at, measured:j.measured_runner_allocation
          }}/></dl><RunnerSizingReview job={j} /></details> : "Unavailable"}</td>
          <td>{j.create_to_start_claim ? durationText(j.create_to_start_claim.nanoseconds) : "Unavailable"}</td>
          <td>{j.execution ? durationText(j.execution.nanoseconds) : "Unavailable"}</td>
          <td>{j.job_link_handle && openJob ? <button type="button" onClick={() => openJob(j,{id:j.job_id,job_link_handle:j.job_link_handle})}>Open job</button> : "Unavailable"}
          {j.run_link_handle && openRun && <button type="button" onClick={() => openRun(j,true)}>Open attempt</button>}</td>
        </tr>)}</tbody>
      </table></div>}
    {rows.length > 0 && <WeeklyAssignments rows={rows} asOf={asOf} results={results} durationText={durationText} />}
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

import {ciAttemptKey, ciJobKey} from "./ci-health-client.js";
import {ciWorkflowKey} from "./ci-health-counts.js";
import {repositoryKey, matchesAttempt, matchesJob} from "./ci-health-filters.js";
import {assignmentStats,nanos} from "./ci-health-assignment-trends.js";

// The same job can appear in the current feed, retained detail and assignment
// history. Never join by runner name, label or proximity in time.
export function compareJobs(attempts, recorded, filter, byWorkflow) {
  const groups = new Map();
  const jobs = new Map();
  function observe(a) {
    const key = byWorkflow ? ciWorkflowKey(a) : repositoryKey(a);
    if (!groups.has(key)) groups.set(key, {key, runs:new Set(), attempts:new Set(), jobs:[]});
    const group = groups.get(key);
    group.runs.add(ciWorkflowKey(a)+":"+a.run_id);
    group.attempts.add(ciAttemptKey(a));
    return group;
  }
  function job(a,id) {
    const group = observe(a);
    const key = ciJobKey(a,id);
    if (!jobs.has(key)) {
      const row = {source:a.source,repository_id:a.repository_id,workflow_id:a.workflow_id,
        run_id:a.run_id,attempt:a.attempt,job_id:id};
      group.jobs.push(row);
      jobs.set(key,row);
    }
    return jobs.get(key);
  }
  for (const a of attempts) {
    observe(a);
    for (const j of a.jobs) {
      const row = job(a,j.id);
      if (row.observed_at && nanos(a.observed_at) < nanos(row.observed_at)) continue;
      Object.assign(row,{observed_at:a.observed_at,status:j.status,conclusion:j.conclusion,
        creation_to_start:j.creation_to_start,queue:j.queue,waiting:j.waiting,execution_ns:j.execution?.nanoseconds});
    }
  }
  for (const a of recorded) {
    if (!matchesAttempt(a,filter) || !matchesJob(a.job_id,a,filter)) continue;
    const row = job(a,a.job_id);
    if (row.execution_ns && a.execution && row.execution_ns !== a.execution.nanoseconds ||
        row.conclusion && a.conclusion && row.conclusion !== a.conclusion) {
      row.assignment_conflict = true;
      continue;
    }
    row.assignment_observed_at = a.observed_at;
    row.create_to_start_claim_ns = a.create_to_start_claim?.nanoseconds;
    row.group_id=a.group_id;
    row.timeline=a.timeline;
    row.runner_id=a.runner_id;
    row.first_sample_at=a.first_sample_at;
    row.last_sample_at=a.last_sample_at;
    for(const key of ["placement_to_create","bootstrap_claim_to_receipt","start_to_assignment_record","completion_record_to_release","stop_to_release","placement_to_release"])if(a[key])row[key+"_ns"]=a[key].nanoseconds;
    row.server=a.server;
    row.started_at=a.started_at;
    row.completed_at=a.completed_at;
    row.allocated_ram_mib=a.allocated_ram_mib;
    row.allocated_disk_mib=a.allocated_disk_mib;
    row.profile = a.profile;
    row.revision = a.revision;
    row.allocated_millicpu = a.allocated_millicpu;
    row.measured = a.measured_runner_allocation;
    if (a.completed_at || !row.status) {
      row.status = a.completed_at ? "completed" : "running";
      row.execution_ns = a.execution?.nanoseconds;
      row.conclusion ??= a.conclusion;
      delete row.waiting;
    }
  }
  return [...groups.values()].map(({key,runs,attempts,jobs}) => {
    const provisioning = jobs.filter(j=>j.create_to_start_claim_ns!==undefined).map(j=>BigInt(j.create_to_start_claim_ns));
    const reserved = jobs.filter(j=>j.execution_ns && j.allocated_millicpu).map(j=>BigInt(j.execution_ns)*BigInt(j.allocated_millicpu));
    const times = jobs.filter(j=>j.execution_ns).map(j=>BigInt(j.execution_ns));
    const queue = jobs.filter(j=>j.queue?.basis==="observed_endpoints").map(j=>BigInt(j.queue.nanoseconds));
    let measured = 0n, allocated = 0n, coverage = 0;
    for (const j of jobs) {
      const cpu = j.measured?.cpu;
      if (cpu?.average_millicpu === undefined || !BigInt(j.allocated_millicpu)) continue;
      measured += BigInt(cpu.average_millicpu)*BigInt(cpu.covered_ns);
      allocated += BigInt(j.allocated_millicpu)*BigInt(cpu.covered_ns);
      coverage++;
    }
    const known = jobs.filter(j=>j.conclusion);
    const rate = result => known.length ? (100*known.filter(j=>j.conclusion===result).length/known.length).toFixed(1)+"%" : "—";
    return {key,runs:runs.size,attempts:attempts.size,jobs,known:known.length,
      failure:rate("failure"),cancelled:rate("cancelled"),queue:assignmentStats(queue),
      provision:assignmentStats(provisioning), reservedCount:reserved.length,
      coreNs:reserved.length ? reserved.reduce((sum,value)=>sum+value)/1000n : undefined,
      execution:assignmentStats(times),total:times.length ? times.reduce((a,b)=>a+b) : undefined,
      cpu:allocated ? Number(measured*1000n/allocated)/10+"%" : "—",coverage};
  });
}

export function downloadHistory(filename, data) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([JSON.stringify(data)],{type:"application/json"}));
  link.download = filename;
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),1000);
}

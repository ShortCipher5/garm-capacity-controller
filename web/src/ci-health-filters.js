import {ciJobKey} from "./ci-health-client.js";
import {ciWorkflowKey} from "./ci-health-counts.js";

export const emptyWorkflowFilter = {group: "", run: "", attempt: "", job: "", runner: "", repo: "", workflow: "", server: "", profile: "", from: "", to: ""};
export const repositoryKey = a => a.source + ":" + a.repository_id;

// Inputs have already passed their independent display leases. Match an exact
// attempt/job before using placement from a retained measurement.
export function retainedAttempts(history, retainedUsage) {
  const usage = new Map((retainedUsage?.jobs ?? []).map(j => [ciJobKey(j, j.job_id), j.resource_usage]));
  return (history?.workflows ?? []).flatMap(w => (w.completed_attempts ?? []).map(a => ({
    ...a, jobs: a.jobs.map(j => ({...j, resource_usage: usage.get(ciJobKey(a, j.id))})),
  })));
}

export function matchesWorkflow(a, filter) {
  return (!filter.repo || repositoryKey(a) === filter.repo) &&
    (!filter.workflow || ciWorkflowKey(a) === filter.workflow);
}

export function matchesAttempt(a, filter) {
  const day = a.observed_at.slice(0, 10);
  return matchesWorkflow(a, filter) && (!filter.run || filter.run === a.run_id) &&
    (!filter.attempt || filter.attempt === a.attempt) &&
    (!filter.from || day >= filter.from) && (!filter.to || day <= filter.to);
}

export function matchesJob(id, placement, filter) {
  return (!filter.job || filter.job === id) &&
    (!filter.runner || filter.runner === placement?.runner_id) &&
    (!filter.server || filter.server === placement?.server) &&
    (!filter.profile || filter.profile === placement?.profile) && (!filter.group || filter.group === placement?.group_id);
}

export function filterAttempts(attempts, filter) {
  return attempts.flatMap(a => {
    if (!matchesAttempt(a, filter)) return [];
    if (!filter.group && !filter.server && !filter.profile && !filter.job && !filter.runner) return [a];
    const jobs = a.jobs.filter(j => matchesJob(j.id, j.executionPlacement ?? j.resource_usage?.measured?.placement, filter));
    return jobs.length ? [{...a, jobs}] : [];
  });
}

// The writer can verify assignment without measuring CPU or RAM. Join only
// the identified job and phase, never a name, runner label or expected host.
export function withRecordedPlacements(attempts, rows = []) {
  if (!rows.length) return attempts;
  const jobs = new Map(rows.map(j => [ciJobKey(j, j.job_id), j]));
  return attempts.map(a => ({...a, jobs:a.jobs.map(j => {
    const r = jobs.get(ciJobKey(a, j.id));
    if (!r || (j.status === "running" ? !!r.completed_at : j.status === "completed" ? !r.completed_at : true) ||
        j.conclusion && r.conclusion && j.conclusion !== r.conclusion ||
        j.execution && j.execution.nanoseconds !== r.execution?.nanoseconds) return j;
    return {...j, executionPlacement:r};
  })}));
}

import React from "react";
import {emptyWorkflowFilter, repositoryKey} from "./ci-health-filters.js";
import {ciWorkflowKey} from "./ci-health-counts.js";

export function WorkflowFilters({attempts, recorded = [], filter, setFilter}) {
  const options = {group: new Map(),repo: new Map(), workflow: new Map(), profile: new Map(), server: new Map()};
  for (const a of [...attempts, ...recorded]) {
    options.repo.set(repositoryKey(a), a.repository_id + " · " + a.source);
    if (filter.repo && filter.repo !== repositoryKey(a)) continue;
    options.workflow.set(ciWorkflowKey(a), a.workflow_id + " · repository " + a.repository_id + " · " + a.source);
    if (filter.workflow && filter.workflow !== ciWorkflowKey(a)) continue;
    if (a.group_id) options.group.set(a.group_id,a.group_id);
    if (a.server) options.server.set(a.server, a.server);
    if (a.profile) options.profile.set(a.profile, a.profile);
    for (const j of a.jobs ?? []) {
      const p = j.resource_usage?.measured?.placement;
      if (!p) continue;
      options.server.set(p.server, p.server);
      options.profile.set(p.profile, p.profile);
    }
  }
  function change(key, value) {
    setFilter(current => ({...current,
      ...(key === "repo" ? {workflow: "", group: "", server: "", profile: ""} : key === "workflow" ? {group: "", server: "", profile: ""} : {}),
      [key]: value}));
  }
  return <fieldset className="ci-health-filter"><legend>Filter workflow history</legend>
    {[["repo", "Repository"], ["workflow", "Workflow"], ["server", "Execution server"], ["profile", "Runner size"], ["group","Original scaling group"]].map(([key, label]) =>
      <label key={key}>{label} <select value={filter[key]} onChange={e => change(key, e.target.value)}>
        <option value="">All</option>
        {Array.from(options[key]).sort((a, b) => a[1].localeCompare(b[1])).map(([id, name]) =>
          <option key={id} value={id}>{name}</option>)}
      </select></label>)}
    {[["run", "Run ID"], ["attempt", "Attempt number"], ["job", "Job ID"], ["runner", "Runner registration ID"]].map(([key, label]) =>
      <label key={key}>{label} <input inputMode="numeric" value={filter[key]} onChange={e => change(key, e.target.value)} /></label>)}
    <label>Observed from (UTC) <input type="date" value={filter.from} max={filter.to || undefined} onChange={e => change("from", e.target.value)} /></label>
    <label>Observed through (UTC) <input type="date" value={filter.to} min={filter.from || undefined} onChange={e => change("to", e.target.value)} /></label>
    <button type="button" disabled={Object.values(filter).every(v => !v)} onClick={() => setFilter(emptyWorkflowFilter)}>Clear filters</button>
    <p className="muted">Enter exact IDs. Dates use the last observation of each attempt or recorded assignment. Runner, server and size filters include jobs with a verified execution placement.</p>
  </fieldset>;
}

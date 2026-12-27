import assert from "node:assert/strict";
import test from "node:test";
import {emptyWorkflowFilter, filterAttempts, retainedAttempts} from "./ci-health-filters.js";

test("workflow filters use complete identities, UTC observation dates and each job's own retained placement", () => {
  const a = {source:"s", repository_id:"9007199254740993", workflow_id:"4", run_id:"6", attempt:"1",
    status:"completed", observed_at:"2026-12-04T23:59:59.999999999Z", jobs:[{id:"9"}, {id:"10"}]};
  const b = {...a, attempt:"2", observed_at:"2026-12-05T00:00:00Z"};
  const foreign = {...b, source:"other"};
  const usage = {jobs:[{...b, job_id:"10", resource_usage:{measured:{placement:{server:"a",profile:"heavy"}}}}]};
  const archived = retainedAttempts({workflows:[{completed_attempts:[a,b,foreign]}]}, usage);
  assert.deepEqual(filterAttempts(archived,{...emptyWorkflowFilter,from:"2026-12-04",to:"2026-12-04"}).map(x => x.attempt), ["1"]);
  const got = filterAttempts(archived,{...emptyWorkflowFilter,repo:"s:9007199254740993", workflow:"s:9007199254740993:4",server:"a",profile:"heavy"});
  assert.equal(got.length,1);
  assert.equal(got[0].attempt,"2");
  assert.deepEqual(got[0].jobs.map(x=>x.id),["10"]);
  assert.equal(filterAttempts(archived,{...emptyWorkflowFilter,server:"b"}).length,0);
  assert.equal(retainedAttempts(null,usage).length,0);
});

test("exact run, attempt, job and runner filters preserve large IDs and require verified placements", () => {
  const job = "9007199254740993", runner = "9007199254740995", run = "9007199254740997";
  const a = {run_id:run, attempt:"2", observed_at:"2026-12-04T00:00:00Z", jobs:[
    {id:job, executionPlacement:{runner_id:runner}},
    {id:"9007199254740992"},
  ]};
  const filter = {...emptyWorkflowFilter, run, attempt:"2", job, runner};
  assert.deepEqual(filterAttempts([a],filter)[0].jobs,[a.jobs[0]]);
  for (const change of [{run:"9007199254740996"},{attempt:"02"},{job:"9007199254740992"},{runner:"9007199254740996"}]) {
    assert.deepEqual(filterAttempts([a],{...filter,...change}),[]);
  }
  assert.deepEqual(filterAttempts([a],{...emptyWorkflowFilter,job:a.jobs[1].id})[0].jobs,[a.jobs[1]]);
});

test("original group filter excludes unknown placement and current membership",()=>{
 const attempt={observed_at:"2026-12-01T00:00:00Z",jobs:[{id:"1",executionPlacement:{group_id:"old"}},{id:"2"},{id:"3",executionPlacement:{group_id:"new"}}]};
 const result=filterAttempts([attempt],{...emptyWorkflowFilter,group:"old"});
 assert.deepEqual(result[0].jobs.map(j=>j.id),["1"]);
});

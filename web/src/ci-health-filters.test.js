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

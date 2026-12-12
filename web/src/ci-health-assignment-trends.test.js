import assert from "node:assert/strict";
import test from "node:test";
import {assignmentStats, weeklyAssignments} from "./ci-health-assignment-trends.js";

const asOf = "2026-12-12T00:00:00.000000001Z";
const job = {source:"s", repository_id:"2", workflow_id:"3", run_id:"4", attempt:"1", job_id:"5",
  observed_at:asOf, completed_at:asOf, conclusion:"success", server:"east", profile:"small", revision:"2",
  execution:{nanoseconds:"100000000000"}};

test("weekly assignments use exact open-left windows and independent result counts", () => {
  const rows = [job, ...["2026-12-05T00:00:00.000000002Z", "2026-12-05T00:00:00.000000001Z",
    "2026-11-28T00:00:00.000000002Z", "2026-11-28T00:00:00.000000001Z",
    "2026-12-12T00:00:00.000000002Z"].map((at, i) => ({...job, observed_at:at, completed_at:at,
      job_id:String(i + 6),conclusion:"failure"}))];
  const [recent, previous] = weeklyAssignments(rows, asOf, "execution")[0].periods;
  assert.equal(recent.count,2);
  assert.equal(previous.count,2);
  assert.equal(recent.outcomes.get("success"),1);
  assert.equal(previous.outcomes.get("failure"),2);
});

test("weekly comparisons separate original placement, revision, retry and scope, excluding unknown sizes and running jobs", () => {
  const rows = [{}, {server:"west"}, {profile:"large"}, {revision:"3"}, {attempt:"2"}, {repository_id:"9"},
    {workflow_id:"9"}, {source:"another"}, {revision:undefined}, {completed_at:undefined}].map((x,i) => ({...job, job_id:String(i+1), ...x}));
  const groups = weeklyAssignments(rows, asOf, "memory");
  assert.equal(groups.length,8);
  assert.ok(groups.every(g => g.periods[0].completed === 1 && g.periods[0].count === 0 && g.periods[0].mean === undefined));
});

test("counters gate coverage independently, gauges preserve samples and missing data stays missing", () => {
  const measured = {...job, measured_runner_allocation:{window_ns:job.execution.nanoseconds,
    cpu:{peak_interval_millicpu:"42",covered_ns:"90000000000"},ram:{sample_peak_bytes:"3021"},
    disk:{state:"verified",version:"disk-measured/v2",read:{bytes:"0",covered_ns:"90000000000"},
      write:{bytes:"512",covered_ns:"89999999999"},used:{sample_peak_bytes:"9007199254740993"}}}};
  for (const [metric,expected] of Object.entries({cpu:42n,memory:3021n,read:0n,write:undefined,used:9007199254740993n})) {
    const [p] = weeklyAssignments([measured,{...job,job_id:"6",conclusion:undefined}], asOf, metric)[0].periods;
    assert.equal(p.completed,2);
    assert.equal(p.outcomes.get(undefined),1);
    assert.equal(p.count,expected === undefined ? 0 : 1);
    assert.equal(p.mean,expected);
  }
  assert.deepEqual(assignmentStats([9n,4n,3n,8n]),{count:4,mean:6n,p50:4n,p95:9n});
});

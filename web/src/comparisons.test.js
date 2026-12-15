import {test} from "node:test";
import assert from "node:assert/strict";
import {compareJobs} from "./comparisons.js";
import {sampledSlots,serverHistoryExport} from "./fleet-observation-client.js";

const a = {source:"fixture",repository_id:"9007199254740993",workflow_id:"9",run_id:"1",attempt:"1",
  observed_at:"2026-01-02T00:00:00Z",job_link_handle:"excluded",jobs:[
    {id:"1",status:"completed",conclusion:"failure",execution:{nanoseconds:"9007199254740993"},
      queue:{basis:"observed_lower_bound",nanoseconds:"120"},job_link_handle:"excluded"},
    {id:"2",status:"queued"}
  ]};
const assignment = {...a,jobs:undefined,job_id:"1",completed_at:a.observed_at,conclusion:"failure",
  execution:a.jobs[0].execution,allocated_millicpu:"2000",measured_runner_allocation:{
    cpu:{average_millicpu:"750",covered_ns:"9007199254740990"}}};

test("one identity across feeds, retries separate and unknown timing excluded",()=>{
  const retry = {...a,attempt:"2",jobs:[{id:"3",status:"completed",conclusion:"cancelled",
    execution:{nanoseconds:"9"},queue:{basis:"observed_endpoints",nanoseconds:"20"}}]};
  const [g] = compareJobs([a,a,retry],[assignment],{},true);
  assert.equal(g.jobs.length,3);
  assert.equal(g.runs,1);
  assert.equal(g.attempts,2);
  assert.equal(g.total,9007199254741002n);
  assert.equal(g.queue.count,1);
  assert.equal(g.queue.p95,20n);
  assert.equal(g.known,2);
  assert.equal(g.failure,"50.0%");
  assert.equal(g.cancelled,"50.0%");
  assert.equal(g.cpu,"37.5%");
  assert.doesNotMatch(JSON.stringify(g.jobs),/excluded/);
});

test("repository comparisons isolate sources, filter recorded dates and omit conflicting measurements",()=>{
  const groups = compareJobs([a,{...a,workflow_id:"2"},{...a,source:"other"}],[{...assignment,conclusion:"success"}],{},false);
  assert.equal(groups.length,2);
  assert.equal(groups[0].runs,2);
  assert.equal(groups[0].coverage,0);
  assert.equal(groups[0].jobs[0].assignment_conflict,true);
  assert.deepEqual(compareJobs([],[assignment],{from:"2026-01-03"},false),[]);
  assert.equal(compareJobs([{...a,jobs:[]}],[],{},true)[0].total,undefined);
});

test("sampled slot estimates omit repeated observations, outages and missing states",()=>{
  const point = minute => {
    const at = new Date(Date.UTC(2026,0,2,0,minute)).toISOString();
    return {sampled_at:at,runner_observed_at:at,runner_states:{active:minute,idle:1,provisioning:0}};
  };
  const result = sampledSlots([point(0),point(1),point(1),point(2),point(10),{},point(12)]);
  assert.deepEqual(result,{duration:60000,active:0.5,idle:1,provisioning:0});
});

test("server exports allowlist known observation fields",()=>{
  const [row] = serverHistoryExport([{os:{cpu_nonidle_bp:0,extra:"omit"},
    charged:{runners:1,extra:"omit"},runner_states:{held:1,extra:"omit"}}]);
  assert.deepEqual(row.os,{cpu_nonidle_bp:0});
  assert.doesNotMatch(JSON.stringify(row),/omit/);
});

test("only matched original assignments supply provisioning and reserved core time",()=>{
  const paired = {...assignment, create_to_start_claim:{basis:"observed_endpoints",nanoseconds:"5410000000"}};
  const [g] = compareJobs([a],[paired],{},true);
  assert.equal(g.provision.count,1);
  assert.equal(g.provision.p95,5410000000n);
  assert.equal(g.coreNs,18014398509481986n);
  const [conflict] = compareJobs([a],[{...paired,conclusion:"cancelled"}],{},true);
  assert.equal(conflict.provision.count,0);
  assert.equal(conflict.coreNs,undefined);
});

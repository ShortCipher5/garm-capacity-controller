import {test} from "node:test";
import assert from "node:assert/strict";
import {changes,checks} from "./continuity.js";
import {routes,elapsed,forecast,matchWait} from "./operations.js";
import {differences,reapply,replay} from "./policy-scenario.js";
import {costReport} from "./resource-report.js";
import {resumePlan,savePlan,savedPlan,discardPlan} from "./operator-preferences.js";

const size=(n,slots=1)=>({runners:slots,cpu_millis:n*1000,ram_mib:n*2048,disk_mib:n*10240});
const zero=size(0,0);
function fixture(){
  const budget=size(12,4);
  const policy={revision:1,repositories:["build","lint"].map((id,i)=>({id,weight:1,priority:i,max_runners:4,pools:[{id,max_runners:4}]})),
    groups:[{id:"parent",name:"shared",limit:budget,hosts:["one"],pools:["build","lint"],repositories:[]},
      {id:"child",name:"sub",parent_id:"parent",limit:budget,hosts:["one"],pools:["build"],repositories:[]}]};
  const observation={policy_revision:"abc",observed_at:new Date().toISOString(),hosts:[{id:"one",budget,allocated:zero}],
    global:{budget,allocated:zero},groups:policy.groups.map(g=>({...g,charged:zero})),repositories:policy.repositories.map((r,i)=>({
      repository_id:r.id,live_allocated_runners:0,controller_max_runners:4,pools:[{pool_id:r.id,ledger_budget:budget,ledger_charged:zero,
        live_allocated_runners:0,controller_max_runners:4,upstream_state:"observed",upstream_garm:{enabled:true,max_runners:4},
        size_profile:i?"small":"heavy",size_profile_resources:size(i?1:4)}]}))};
  return {policy,observation};
}

test("aged heavy backlog under sustained small demand respects eligibility and inherited ceilings",()=>{
  for(const weight of [0,2]){
    const {policy,observation}=fixture();
    policy.groups[0].weight=weight;
    const demand=[{pool:"build",host:"one",age:0},...Array.from({length:16},()=>({pool:"lint",host:"one",age:10}))];
    for(const age of [1799,1800,1801]){
      demand[0].age=age;
      const run=replay(policy,observation,demand);
      assert.equal(run[0].pool,age<1800?"lint":"build");
      assert.deepEqual(run,replay(policy,structuredClone(observation),demand));
      assert.equal(run.filter(r=>r.position).length,4);
    }
    for(const key of ["cpu_millis","ram_mib","disk_mib","runners"]){
      const limited=structuredClone(policy);
      limited.groups[1].limit={...limited.groups[1].limit,[key]:size(4)[key]-1};
      const run=replay(limited,observation,demand);
      assert.equal(run[0].pool,"lint");
      assert.ok(run.find(x=>x.pool==="build").reasons.includes("Group "+key));
    }
  }
});

test("weight changes dominant share while retained work stays charged",()=>{
  const {policy,observation}=fixture();
  policy.repositories[1].priority=0;
  observation.repositories.forEach(r=>{r.pools[0].ledger_charged=size(1);r.live_allocated_runners=1;});
  const jobs=["build","lint"].map(pool=>({pool,age:1,host:"one"}));
  assert.equal(replay(policy,observation,jobs)[0].pool,"build");
  policy.repositories[1].weight=2;
  assert.equal(replay(policy,observation,jobs)[0].pool,"lint");
  observation.groups[0].charged=size(9,3);
  assert.equal(replay(policy,observation,jobs).filter(x=>x.position).length,1);
});

test("three-way review only reapplies selected scalars to surviving identities",()=>{
  const {policy}=fixture();
  const draft=structuredClone(policy),current=structuredClone(policy);
  draft.groups[0].limit.runners=3;
  draft.groups[0].limit.cpu_millis=10000;
  draft.groups[0].limit.ram_mib=16000;
  draft.repositories[1].pools[0].max_runners=2;
  current.groups[0].limit.runners=1;
  current.repositories[1].pools=[];current.revision++;
  const rows=differences(policy,draft,current);
  const conflict=rows.find(r=>r.field==="runners");
  const removed=rows.find(r=>r.field==="max_runners");
  const selected=rows.find(r=>r.field==="cpu_millis");
  const unselected=rows.find(r=>r.field==="ram_mib");
  assert.equal(conflict.canApply,false);
  assert.equal(removed.canApply,false);
  assert.equal(selected.canApply,true);
  assert.equal(unselected.canApply,true);
  assert.throws(()=>reapply(current,[conflict]),/Review removed or new resources separately/);
  assert.throws(()=>reapply(current,[removed]),/Review removed or new resources separately/);
  const next=reapply(current,[selected]);
  // Concurrent edits are read-only; only chosen, non-conflicting fields survive.
  assert.equal(next.groups[0].limit.runners,1);
  assert.equal(next.groups[0].limit.cpu_millis,10000);
  assert.equal(next.groups[0].limit.ram_mib,current.groups[0].limit.ram_mib);
  assert.equal(next.revision,2);
  assert.equal(next.repositories[1].pools.length,0);
  assert.equal(current.groups[0].limit.runners,1);
  assert.equal(current.groups[0].limit.cpu_millis,12000);
});

test("three independent failures, missing first birth and changed observations",()=>{
  const data={pools:[{id:"p"}],observed_at:new Date().toISOString(),admission_ready:false};
  const hosts=[{id:"a"},{id:"b"}];
  const key=(scope,...identity)=>JSON.stringify([scope,...identity]);
  const missing=checks(data,hosts,null,null);
  assert.equal(missing.find(x=>x.key===key("First allocation")).state,"dependent");
  const observed={...data,fleet_summary:{recent_lanes:[]}};
  const a=checks(observed,hosts,null,null);
  assert.equal(a.filter(x=>x.state==="blocked").length,3);
  assert.equal(a.find(x=>x.key===key("First allocation")).state,"unobserved");
  const b=checks({...observed,admission_ready:true},[{id:"b",runner_states:{held:1}}],null,null);
  const diff=changes(a,b);
  assert.equal(diff.find(r=>r.key===key("Server","a")).state,"unconfirmed");
  assert.equal(diff.find(r=>r.key===key("Retained capacity","b")).change,"new");
  assert.equal(diff.find(r=>r.key===key("Site")).change,"observed after blocked");
});

test("no host slots or incomplete physical evidence never gives an available route",()=>{
  const {observation:s}=fixture();
  const data={...s,pools:[{id:"build",hosts:["one"]}],admission_ready:true,experimental_provisioning_enabled:true};
  const h={...s.hosts[0],mode:"enabled",observation_fresh:true,last_observed_healthy:true,backend_binding_status:"bound_observation"};
  s.upstream_observed_at=s.observed_at;
  assert.equal(routes(data,s,[h],Date.now())[0].fit,3);
  h.allocated=size(1,4);
  assert.equal(routes(data,s,[h],Date.now())[0].fit,null);
  h.allocated=zero;h.observation_fresh=false;
  assert.equal(routes(data,s,[h],Date.now())[0].fit,null);
  assert.equal(elapsed({nanoseconds:"2110000000000"}),"35m 10s");
  const j={job:"1",repo:"2",workflow:"3"};
  assert.deepEqual(matchWait(j,[{job_id:"1",repository_id:"2",workflow_id:"3"}],[j,j]),[]);
});

test("private browser plan revalidates names and never reuses a handoff",async()=>{
  const rows=["a","b","c","d"].map((name,i)=>({id:String(i+1),owner_id:"9",owner:"team",name,registration:"private-link"}));
  let stored;
  globalThis.localStorage={setItem:(_,v)=>stored=v,getItem:()=>stored,removeItem:()=>stored=null};
  try{
    await savePlan(rows);
    assert.doesNotMatch(stored,/private-link|team/);
    const diff=await resumePlan([...rows.slice(0,2),{...rows[2],name:"renamed"}],savedPlan());
    assert.equal(diff.matches.length,2);assert.equal(diff.changed.length,1);assert.equal(diff.unavailable,1);
    const value=JSON.parse(stored);value.created=0;stored=JSON.stringify(value);
    assert.equal(savedPlan(),null);discardPlan();assert.equal(stored,null);
  }finally{delete globalThis.localStorage;}
});

test("cost basis reconciles partial expenditure, no successful jobs and missing measurements",()=>{
  const now=Date.now();
  const job={started_at:new Date(now-86400000).toISOString(),completed_at:new Date(now).toISOString(),server:"one",execution_ns:"86400000000000",conclusion:"failure"};
  const result=costReport([job],"one","300",1,"slots",now);
  assert.equal(result.rows[0].cents,1000n);
  assert.equal(result.residual,29000n);
  assert.equal(result.successful,0);
  assert.equal(costReport([job],"one","300",1,"cpu",now).residual,30000n);
  assert.equal(forecast([[0,0],[1,0]],10,1),null);
  const series=Array.from({length:7},(_,i)=>[100*i,i]);
  assert.equal(forecast(series,10,100).remaining,400);
  series[4][0]+=1;
  assert.equal(forecast(series,10,100),null);
});

import {simulate,arrivalTrace} from "./resource-report.js";
test("fixed trace shows incompatible hardware has zero benefit and priority can hurt a sibling",()=>{
  const trace=["a","b","a"].map(repo=>({repo,at:0,runtime:10000,workflow:"1"}));
  const base=simulate(trace,1);
  assert.equal(base[1].max,10);
  assert.equal(simulate(trace,1,"a")[1].max,20);
  assert.equal(simulate(trace,2)[1].max,0);
  assert.equal(simulate(trace,1,"","a/1")[1].max,8);
  assert.equal(arrivalTrace([{server:"host",profile:"small",queue:{basis:"observed_lower_bound"}}],"host","small").length,0);
});

import {recurring} from "./resource-report.js";
test("recurring UTC windows isolate missing weeks, flat demand and a held-out burst",()=>{
  const hour=3600000,start=Date.UTC(2026,10,8,9);
  const jobs=[1,2,3,4].flatMap(n=>Array.from({length:n===1?3:1},(_,i)=>{
    const at=start-n*168*hour;
    return {server:"one",profile:"small",repository_id:"2",execution_ns:"1",started_at:new Date(at).toISOString(),
      completed_at:new Date(at+(i?hour/2:hour*2)).toISOString()};
  }));
  const [burst,flat,missing]=recurring(jobs,start,1,start-hour);
  assert.equal(burst.error,2);
  assert.equal(burst.history[3].overSeconds,1800);
  assert.equal(flat.error,0);
  assert.equal(missing.estimate,null);
  assert.equal(missing.history[0].overSeconds,null);
});

import {validatePlan} from "./operator-preferences.js";
test("portable checklist discards foreign fields, rejects stale or duplicate identities",()=>{
  const row={id:"a".repeat(64),name:"b".repeat(64),linked:false};
  const plan={created:Date.now(),rows:[row]};
  assert.deepEqual(validatePlan({...plan,rows:[{...row,registration:"unverified"}]}),plan);
  assert.throws(()=>validatePlan({...plan,rows:[row,row]}));
  assert.throws(()=>validatePlan({...plan,created:0}));
});

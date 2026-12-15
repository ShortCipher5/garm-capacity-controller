import test from 'node:test';
import assert from 'node:assert/strict';
import {brokerPolicyDraftReview,warmIdleDraftTotal} from './broker-policy-review.js';
const repo='11111111-1111-4111-8111-111111111111',pool='22222222-2222-4222-8222-222222222222',other='33333333-3333-4333-8333-333333333333';
const policy=()=>({revision:4,repositories:[{id:repo,weight:1,max_runners:5,pools:[{id:pool,max_runners:4,warm_idle:1}]}]});
test('exact review preserves saved values, zero, add/remove and verifies no automatic edit',()=>{
 const saved=policy(), draft=structuredClone(saved);
 draft.repositories[0].weight=2;
 draft.repositories[0].pools[0].warm_idle=0;
 assert.deepEqual(brokerPolicyDraftReview(saved,draft,false),{state:'changed',rows:[
  {repository:repo,fields:[{label:'Fairness weight',before:1,after:2}]},
  {repository:repo,pool,fields:[{label:'Warm idle target',before:1,after:0}]},
 ]});
 assert.deepEqual(saved,policy());
 draft.repositories[0].pools[0].id=other;
 const {rows}=brokerPolicyDraftReview(saved,draft,false);
 assert.equal(rows[1].pool,pool);assert.equal(rows[1].fields[0].after,undefined);
 assert.equal(rows[2].pool,other);assert.equal(rows[2].fields[1].after,0);
 assert.equal(brokerPolicyDraftReview(saved,policy(),false).state,'unchanged');
});
test('stale and unreviewable drafts never expose a misleading comparison',()=>{
 const saved=policy(),draft=policy();
 draft.repositories.push(draft.repositories[0]);
 assert.deepEqual(brokerPolicyDraftReview(saved,draft,false),{state:'invalid',rows:[]});
 assert.deepEqual(brokerPolicyDraftReview(saved,draft,true),{state:'stale',rows:[]});
 assert.deepEqual(brokerPolicyDraftReview(saved,{...draft,revision:5},false),{state:'stale',rows:[]});
});

test('soft pool target sum preserves invalid and blank draft values as unavailable',()=>{
 assert.equal(warmIdleDraftTotal([]),0);
 assert.equal(warmIdleDraftTotal([{warm_idle:2,max_runners:3},{warm_idle:1,max_runners:1}]),3);
 for(const invalid of ['',-1,0.5,4,undefined])assert.equal(warmIdleDraftTotal([{warm_idle:invalid,max_runners:3}]),null);
});

test('omitted prepared minimum means zero in the draft comparison',()=>{
 const saved=policy();
 saved.repositories[0].pools[0].warm_idle=0;
 const draft=structuredClone(saved);
 draft.repositories[0].pools[0].min_prepared=0;
 assert.equal(brokerPolicyDraftReview(saved,draft,false).state,'unchanged');
 draft.repositories[0].pools[0].min_prepared=1;
 assert.deepEqual(brokerPolicyDraftReview(saved,draft,false).rows,[{repository:repo,pool,fields:[{label:'Prepared minimum',before:0,after:1}]}]);
});

test('outer scheduling changes are explicit and invalid weights cannot reach review',()=>{
 const saved=policy();
 saved.groups=[{id:other,name:"Build",hosts:["host-a"],repositories:[repo],pools:[],limit:{cpu_millis:2000,ram_mib:2048,runners:2}}];
 const draft=structuredClone(saved);
 const group=draft.groups[0];
 group.priority=0;
 group.weight=0;
 assert.equal(brokerPolicyDraftReview(saved,draft,false).state,'unchanged');
 group.weight=3;
 group.priority=10;
 const review=brokerPolicyDraftReview(saved,draft,false);
 assert.equal(review.state,'changed');
 assert.equal(JSON.parse(review.rows[0].fields[0].after).weight,3);
 assert.equal(JSON.parse(review.rows[0].fields[0].after).priority,10);
 for(const bad of [-1,1.5,1000001,"",null]){
   group.weight=bad;
   assert.equal(brokerPolicyDraftReview(saved,draft,false).state,'invalid');
 }
});

test("placement edits are explicit, validated, and survive rebase", async () => {
  const {differences,reapply}=await import("./policy-scenario.js");
  const saved=policy(), draft={...saved,placement:"preserve_sole_fits"};
  assert.deepEqual(brokerPolicyDraftReview(saved,draft,false).rows,[
    {repository:"Fleet",fields:[{label:"Queued job placement",before:"Default",after:"Preserve sole fits"}]}
  ]);
  const current={...saved,revision:saved.revision+1};
  assert.deepEqual(reapply(current,differences(saved,draft,current)),{...draft,revision:current.revision});
  assert.equal(brokerPolicyDraftReview(saved,{...draft,placement:"other"},false).state,"invalid");
});

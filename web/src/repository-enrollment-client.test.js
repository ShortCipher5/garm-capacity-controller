import test from "node:test";
import assert from "node:assert/strict";
import {submitRepositoryEnrollment} from "./repository-enrollment-client.js";

const secret="d".repeat(64);
const revision="e".repeat(64);
const github_id="9007199254740993";
const repo="11111111-1111-1111-1111-111111111111";
const pool="22222222-2222-2222-2222-222222222222";
const group="33333333-3333-3333-3333-333333333333";

test("repository writes send only management token and the reviewed fixed operation",async()=>{
 for(const action of ["review","register","recover","stage","attach"]){
  let calls=0;
  const staged=action==="stage"||action==="attach";
  const received={github_id,...(action==="review"?
   {owner:"example",name:".github",github_owner_id:"7",revision,pool_staging_available:true,group_id:group,budget_policy_revision:9}:
   {repository_id:repo,registered:true,pool_staged:staged,active:false,immutable_binding:false,budget_staged:action==="attach",budget_attached:false,...(staged?{pool_id:pool,group_id:group}:{})})};
  assert.deepEqual(await submitRepositoryEnrollment(secret,{action,github_id,revision,budget_policy_revision:9,secret:"not sent",url:"not sent"},{fetcher:async(url,opts)=>{
   calls++;assert.equal(url,"/admin/api/v1/repository-enrollment");assert.equal(opts.method,"POST");
   assert.equal(opts.headers.Authorization,`Bearer ${secret}`);assert.equal(opts.redirect,"error");assert.equal(opts.credentials,"omit");
   assert.deepEqual(JSON.parse(opts.body),{action,github_id,...(action==="review"?{}:{revision}),...(action==="attach"?{budget_policy_revision:9}:{})});
   return {ok:true,json:async()=>received};
  }}),received);
  assert.equal(calls,1);
 }
});

test("uncertain outcomes are not retried and a claimed activation is rejected",async()=>{
 let calls=0;
 await assert.rejects(submitRepositoryEnrollment(secret,{action:"register",github_id,revision},{fetcher:async()=>{calls++;throw Error("connection lost")}}),/No retry/);
 assert.equal(calls,1);
 await assert.rejects(submitRepositoryEnrollment(secret,{action:"register",github_id,revision},{fetcher:async()=>({ok:true,json:async()=>({github_id,repository_id:repo,registered:true,pool_staged:false,budget_staged:false,budget_attached:false,active:true})})}),/confirmation unavailable/);
});

test("review pins one approved existing pool UUID and accepts only a staged existing result",async()=>{
 const reviewed={github_id,owner:"example",name:".github",github_owner_id:"7",revision,pool_staging_available:true,group_id:group,budget_policy_revision:9,existing_pool_id:pool};
 const response=(v)=>async()=>({ok:true,json:async()=>v});
 assert.deepEqual(await submitRepositoryEnrollment(secret,{action:"review",github_id},{fetcher:response(reviewed)}),reviewed);
 for(const v of [{...reviewed,existing_pool_id:"../other"},{...reviewed,pool_staging_available:false}]){
  await assert.rejects(submitRepositoryEnrollment(secret,{action:"review",github_id},{fetcher:response(v)}),/Invalid registration review/);
 }
 const staged={github_id,repository_id:repo,pool_id:pool,group_id:group,registered:true,pool_staged:true,budget_staged:false,budget_attached:false,active:false,immutable_binding:false,existing_pool:true};
 assert.deepEqual(await submitRepositoryEnrollment(secret,{action:"stage",github_id,revision},{fetcher:response(staged)}),staged);
 await assert.rejects(submitRepositoryEnrollment(secret,{action:"stage",github_id,revision},{fetcher:response({...staged,existing_pool:"true"})}),/confirmation unavailable/);
});

test("promotion sends only a server review and never reports a pool activation",async()=>{
 for(const action of ["review_promotion","promote"]){
  const promotion_revision="a".repeat(64),received={github_id,repository_id:repo,pool_id:pool,group_id:group,active:false,budget_attached:action==="promote",promotion_revision,budget_policy_revision:7,max_runners:2};
  const input={action,github_id,revision,promotion_revision,budget_policy_revision:4,fence:"forged"};
  assert.deepEqual(await submitRepositoryEnrollment(secret,input,{fetcher:async(u,o)=>{
   assert.deepEqual(JSON.parse(o.body),{action,github_id,revision,...(action==="promote"?{promotion_revision}:{})});
   return {ok:true,json:async()=>received};
  }}),received);
  await assert.rejects(submitRepositoryEnrollment(secret,input,{fetcher:async()=>({ok:true,json:async()=>({...received,active:true})})}),/confirmation unavailable/);
 }
});

test("repository readiness admits only server-owned statuses",async()=>{
 const reviewed={github_id,owner:"example",name:".github",github_owner_id:"7",revision,pool_staging_available:true,group_id:group,budget_policy_revision:9};
 const response=(v)=>async()=>({ok:true,json:async()=>v});
 for (const registration_readiness of ["ready","recorded","reconcile","existing_unconfirmed","duplicate","garm_unavailable","webhook_secret_unavailable"]){
   const v={...reviewed,registration_readiness};
   assert.deepEqual(await submitRepositoryEnrollment(secret,{action:"review",github_id},{fetcher:response(v)}),v);
 }
 await assert.rejects(submitRepositoryEnrollment(secret,{action:"review",github_id},{fetcher:response({...reviewed,registration_readiness:"untrusted value"})}),/Invalid registration readiness/);
});

test("recovery distinguishes a historical receipt from current proof without retrying or echoing upstream errors",async()=>{
 let calls=0;
 const check=async(code,pattern)=>assert.rejects(submitRepositoryEnrollment(secret,{action:"recover",github_id,revision},{fetcher:async()=>{
  calls++;return {ok:false,status:409,json:async()=>({code,error:"do not echo this upstream detail"})};
 }}),e=>pattern.test(e.message)&&!e.message.includes("upstream detail"));
 await check("stock_registration_unverified",/historical receipt is retained/);
 await check("unknown",/Could not complete/);
 assert.equal(calls,2);
});

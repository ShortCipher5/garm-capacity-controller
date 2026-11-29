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

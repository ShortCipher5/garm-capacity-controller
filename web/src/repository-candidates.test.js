import test from "node:test";
import assert from "node:assert/strict";
import {repositoryCandidates,reviewedRepository} from "./repository-candidates.js";
import {ReadSession,SessionEnded} from "./client.js";
const row={github_id:"9007199254740993",owner:"demo",name:"renamed"};
const view={registration_available:false,repositories:[row]};
const resource={cpu_millis:0,ram_mib:0,runners:0};
const overview={mode:"experimental-ledger",management_enabled:false,policy_revision:"f".repeat(64),experimental_provisioning_enabled:false,admission_ready:false,epoch:0,immutable_execution_plans:0,legacy_unplanned_reservations:0,legacy_source_preparations:0,observed_at:"2026-01-01T00:00:00Z",global:{budget:resource,allocated:resource},hosts:[],pools:[],states:{},events:[],repository_catalog_available:true};
test("keeps GitHub IDs exact, rejects ambiguous rows and unexpected writer grants",()=>{
 assert.deepEqual(repositoryCandidates(view),[row]);
 for(const v of [{...view,registration_available:true},{...view,repositories:[row,{...row,name:"old"}]},{...view,repositories:[{...row,github_id:Number(row.github_id)}]},{...view,repositories:[{...row,github_id:"9223372036854775808"}]}])assert.throws(()=>repositoryCandidates(v));
});
test("candidate review reads only the fixed authorized route, and disconnect fences a late result",async()=>{
 const key="a".repeat(64);let release,started,pause=false;const inflight=new Promise(r=>started=r);
 const session=new ReadSession(async(url,opts)=>{
  if(url.endsWith("/overview"))return {ok:true,status:200,json:async()=>overview};
  assert.equal(url,"/admin/api/v1/repository-candidates");assert.equal(opts.method,"GET");assert.equal(opts.headers.Authorization,"Bearer "+key);assert.equal(opts.redirect,"error");assert.equal(opts.credentials,"omit");
  return {ok:true,status:200,json:async()=>{if(pause){started();await new Promise(r=>release=r)}return view;}};
 });
 await session.connect(key);assert.deepEqual(await session.repositoryCandidatesSnapshot(),[row]);pause=true;
 const rejected=assert.rejects(session.repositoryCandidatesSnapshot(),SessionEnded);await inflight;session.disconnect();release();await rejected;
});

test("review only accepts a canonical ID and a GET response matching it exactly",async()=>{
 const key="a".repeat(64);let calls=0;
 const detail={...row,github_owner_id:"99",archived:true,disabled:false,registration_available:false};
 const session=new ReadSession(async(url,opts)=>{
   if(url.endsWith("/overview"))return {ok:true,status:200,json:async()=>overview};
   calls++;assert.equal(url,"/admin/api/v1/repository-candidates/review/"+row.github_id);
   assert.equal(opts.method,"GET");assert.equal(opts.headers.Authorization,"Bearer "+key);assert.equal(opts.redirect,"error");
   return {ok:true,status:200,json:async()=>detail};
 });
 await session.connect(key);
 for (const id of ["",0,"123/4","002","9223372036854775808"]) await assert.rejects(session.repositoryCandidatesSnapshot({reviewID:id}));
 assert.equal(calls,0);
 const actual=await session.repositoryCandidatesSnapshot({reviewID:row.github_id});
 assert.deepEqual(actual,{...row,github_owner_id:"99",archived:true,disabled:false});
 detail.github_id="2";await assert.rejects(session.repositoryCandidatesSnapshot({reviewID:row.github_id}));
});

test("special .github repo does not hide its neighbors and review keeps its identity",()=>{
 const special={...row,github_id:"43",name:".github"};
 assert.deepEqual(repositoryCandidates({...view,repositories:[special,row]}),[special,row]);
 assert.equal(reviewedRepository({...special,registration_available:false,github_owner_id:"42",archived:false,disabled:false},"43").name,".github");
 for(const name of [".","..","a/b","%2e", "a?b"]) assert.throws(()=>repositoryCandidates({...view,repositories:[{...special,name}]}));
 assert.throws(()=>repositoryCandidates({...view,repositories:[{...special,owner:".github"}]}));
});

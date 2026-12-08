import { test } from "node:test";
import assert from "node:assert/strict";
import { applyGarmChange, validateDisabledPoolStageReview, validateGarm } from "./garm-client.js";
import { ReadSession, SessionEnded } from "./client.js";
const read="a".repeat(64),write="c".repeat(64);
const settings={settings_available:true,writes_enabled:true,write_blocked:false,history:[],history_truncated:false,settings:{pools:[{id:"00000000-0000-4000-8000-000000000001",provider_name:"capacity",fingerprint:"f".repeat(64),enabled:true,priority:0,max_runners:4,min_idle_runners:1,generation:1,tags:["linux"]}],repositories:[],writes_enabled:true}};
const resources={cpu_millis:0,ram_mib:0,runners:0};
const overview={mode:"experimental-ledger",management_enabled:true,policy_revision:"f".repeat(64),experimental_provisioning_enabled:false,admission_ready:false,epoch:0,immutable_execution_plans:0,legacy_unplanned_reservations:0,legacy_source_preparations:0,observed_at:"2026-01-01T00:00:00Z",global:{budget:resources,allocated:resources},hosts:[],pools:[],events:[],states:{}};
test("Garm settings reject malformed or misleading types",()=>{
 assert.equal(validateGarm(settings),settings);
 for(const mutate of [(v)=>v.write_blocked="false",(v)=>delete v.settings_available,(v)=>v.settings.pools[0].priority=Number.MAX_SAFE_INTEGER+1,(v)=>v.settings.pools[0].tags=[1],(v)=>v.history={}]){
  const v=structuredClone(settings);mutate(v);assert.throws(()=>validateGarm(v),/unsupported/);
 }
});
test("Garm mutation is exact typed same-origin one-shot with no credential persistence",async()=>{
 let calls=0;
 const change={request_id:"11111111-1111-4111-8111-111111111111",target:settings.settings.pools[0].id,fingerprint:"f".repeat(64),reason:"test",pool:{priority:2}};
 const fetcher=async function(url,options){calls++;assert.equal(this,globalThis);assert.equal(url,"/admin/api/v1/garm/pool");assert.equal(options.method,"POST");assert.equal(options.headers.Authorization,`Bearer ${write}`);assert.equal(options.credentials,"omit");assert.equal(options.cache,"no-store");assert.equal(options.redirect,"error");assert.deepEqual(JSON.parse(options.body),change);return{ok:true,status:200,json:async()=>({recorded_confirmed:true})};};
 await applyGarmChange(write,"pool",change,{fetcher});assert.equal(calls,1);
 await assert.rejects(applyGarmChange("bad","pool",change,{fetcher}),/management token/);
 await assert.rejects(applyGarmChange(write,"delete",change,{fetcher}),/Unsupported/);assert.equal(calls,1);
});
test("Garm unknown outcome and rejection never silently retry",async()=>{
 for(const [status,message]of[[401,/read token cannot/],[409,/pending/],[400,/unsafe/],[503,/outcome unavailable/]]){
  let calls=0;await assert.rejects(applyGarmChange(write,"pool",{}, {fetcher:async()=>{calls++;return{status,ok:false};}}),message);assert.equal(calls,1);
 }
 let calls=0;await assert.rejects(applyGarmChange(write,"pool",{}, {fetcher:async()=>{calls++;throw Error("private upstream URL");}}),/outcome unknown/);assert.equal(calls,1);
});
test("remote read keeps token in session and disconnect fences ignored-abort response",async()=>{
 let resolve;
 const session=new ReadSession(async(url,options)=>{
  assert.equal(options.headers.Authorization,`Bearer ${read}`);assert.equal(options.credentials,"omit");assert.equal(options.redirect,"error");assert.equal(options.cache,"no-store");
  if(url.endsWith("overview"))return{ok:true,status:200,json:async()=>overview};
  return new Promise((done)=>resolve=done);
 });
 await session.connect(read);const pending=session.garmSnapshot();session.disconnect();resolve({ok:true,status:200,json:async()=>settings});await assert.rejects(pending,SessionEnded);await assert.rejects(session.garmSnapshot(),SessionEnded);
});
test("ordinary overview refresh does not supersede current remote discovery",async()=>{
 let resolve;
 const session=new ReadSession(async(url)=>url.endsWith("overview")?{ok:true,status:200,json:async()=>overview}:new Promise((done)=>resolve=done));
 await session.connect(read);const pending=session.garmSnapshot();await session.refresh();resolve({ok:true,status:200,json:async()=>settings});assert.deepEqual(await pending,settings);session.disconnect();
});

test("inventory validates safe read-only hashes and rejects contradictory identities",()=>{
 const value=structuredClone(settings);value.pool_inventory={pools:[{...value.settings.pools[0],fingerprint:"",configured:true,discovery_fingerprint:"a".repeat(64)}],missing_configured_pool_ids:[]};
 assert.equal(validateGarm(value),value);
 for(const mutate of [v=>v.pool_inventory.pools[0].fingerprint="f".repeat(64),v=>v.pool_inventory.pools.push(v.pool_inventory.pools[0]),v=>v.pool_inventory.missing_configured_pool_ids.push(v.pool_inventory.pools[0].id),v=>v.pool_inventory.pools[0].configured="true"]){const bad=structuredClone(value);mutate(bad);assert.throws(()=>validateGarm(bad),/unsupported/);}
});

test("zero-enrolled discovery cannot advertise editable state",()=>{
 const v=structuredClone(settings);v.discovery_only=true;v.settings_available=false;v.writes_enabled=false;v.settings.writes_enabled=false;v.settings.pools=[];v.settings.repositories=[];
 assert.equal(validateGarm(v),v);
 for(const mutate of [x=>x.writes_enabled=true,x=>x.settings_available=true,x=>x.settings.pools=settings.settings.pools]){const bad=structuredClone(v);mutate(bad);assert.throws(()=>validateGarm(bad),/unsupported/);}
});

test("inventory ownership is exact typed metadata, missing legacy metadata remains unknown",()=>{
 const value=structuredClone(settings);
 value.pool_inventory={pools:[{...value.settings.pools[0],fingerprint:"",configured:false,discovery_fingerprint:"a".repeat(64)}],missing_configured_pool_ids:[]};
 assert.equal(validateGarm(value),value);
 for(const kind of ["repository","organization","enterprise","unknown"]){const v=structuredClone(value);v.pool_inventory.pools[0].owner_kind=kind;if(kind!=="unknown")v.pool_inventory.pools[0].owner_id="abcdefab-1111-4111-8111-111111111111";assert.equal(validateGarm(v),v);}
 for(const owner of [{owner_kind:null},{owner_kind:"user"},{owner_kind:"Repository"},{owner_id:"abcdefab-1111-4111-8111-111111111111"},{owner_kind:"unknown",owner_id:""},{owner_kind:"unknown",owner_id:null},{owner_kind:"repository"},{owner_kind:"repository",owner_id:3},{owner_kind:"repository",owner_id:"ABCDEFAB-1111-4111-8111-111111111111"},{owner_kind:"repository",owner_id:"<script>bad</script>"}]){
  const bad=structuredClone(value);Object.assign(bad.pool_inventory.pools[0],owner);assert.throws(()=>validateGarm(bad),/unsupported/);
 }
});

test("inventory future-runner tags respect upstream read bounds without treating tags as markup",()=>{
 const v=structuredClone(settings);v.pool_inventory={pools:[{...v.settings.pools[0],fingerprint:"",configured:false,discovery_fingerprint:"a".repeat(64)}],missing_configured_pool_ids:[]};
 for(const tags of [[],["linux","<script>text</script>"],["é".repeat(128)],[" spaced "]]){v.pool_inventory.pools[0].tags=tags;assert.equal(validateGarm(v),v);}
 for(const tags of [null,[3],[""],["linux","linux"],["x".repeat(257)],["é".repeat(129)],["line\nnext"],["\u0085"],Array.from({length:101},(_,i)=>`tag${i}`)]){v.pool_inventory.pools[0].tags=tags;assert.throws(()=>validateGarm(v),/unsupported/);}
});

test("editable settings refuse ambiguous target identities and excessive configured scope",()=>{
 const repo={id:settings.settings.pools[0].id,owner:"org",name:"repo",pool_balancing_type:"pack",fingerprint:"b".repeat(64)};
 const good=structuredClone(settings);good.settings.repositories=[repo];
 // Equal spelling across different endpoint namespaces is not a collision.
 assert.equal(validateGarm(good),good);
 for(const mutate of [v=>v.settings.pools.push({...v.settings.pools[0],priority:9}),v=>v.settings.repositories.push({...repo,pool_balancing_type:"roundrobin"}),v=>v.settings.pools[0].id="",v=>v.settings.repositories[0].id="",v=>v.settings.pools.push(null)]){
  const bad=structuredClone(good);mutate(bad);assert.throws(()=>validateGarm(bad),/unsupported/);
 }
 const bounded=structuredClone(settings);
 bounded.settings.pools=Array.from({length:1000},(_,i)=>({...settings.settings.pools[0],id:`legacy-${i}`}));
 assert.equal(validateGarm(bounded),bounded);
 bounded.settings.repositories=[repo];assert.throws(()=>validateGarm(bounded),/unsupported/);
 const empty=structuredClone(settings);empty.settings.pools=[];assert.equal(validateGarm(empty),empty);
});

test("pending resolution capability is optional for older servers and strictly boolean",()=>{
 const v=structuredClone(settings);
 v.pending={request_id:"11111111-1111-4111-8111-111111111111",kind:"pool",target:"pool",started_at:"2026-01-01T00:00:00Z"};
 assert.equal(validateGarm(v),v);
 for(const value of [false,true]) {v.pending.resolution_available=value;assert.equal(validateGarm(v),v);}
 for(const value of ["true",1,null,{}]) {v.pending.resolution_available=value;assert.throws(()=>validateGarm(v),/unsupported/);}
});
test('original receipt requirement is a write block, not a replay capability',()=>{
 const pending={request_id:'x',kind:'pool',target:'x',started_at:'2026-01-01T00:00:00Z',state:'unknown',resolution_available:false,original_receipt_required:true};
 const response={...structuredClone(settings),write_blocked:true,pending};
 assert.equal(validateGarm(response),response);
 for(const change of [{kind:'repository'},{state:undefined},{resolution_available:true},{resolution_available:undefined},{original_receipt_required:false},{original_receipt_required:'true'},{original_receipt_required:null}]){
  assert.throws(()=>validateGarm({...response,pending:{...pending,...change}}),/unsupported/);
 }
 assert.throws(()=>validateGarm({...response,write_blocked:false}),/unsupported/);
});
test('restricted managed mode rejects malformed capability or unsupported resolution',()=>{const v={...structuredClone(settings),maximum_reduction_only:true};assert.equal(validateGarm(v),v);assert.throws(()=>validateGarm({...v,maximum_reduction_only:'true'}));assert.throws(()=>validateGarm({...v,pending:{request_id:'x',kind:'pool',target:'x',started_at:'2026-01-01T00:00:00Z',resolution_available:true}}));const withRepo=structuredClone(v);withRepo.settings.repositories=[{id:'repo',owner:'o',name:'r',pool_balancing_type:'pack',fingerprint:'f'.repeat(64)}];assert.throws(()=>validateGarm(withRepo));});

test("managed history availability is explicit and typed",()=>{assert.equal(validateGarm({...settings,managed_history_available:false}).managed_history_available,false);assert.throws(()=>validateGarm({...settings,managed_history_available:"true"}));});

test("pending evidence is an optional closed enum and does not alter write blocking",()=>{
 const v=structuredClone(settings);v.write_blocked=true;
 v.pending={request_id:"11111111-1111-4111-8111-111111111111",kind:"pool",target:"pool",started_at:"2026-01-01T00:00:00Z"};
 assert.equal(validateGarm(v),v);
 for(const state of ["pending","unknown"]) {v.pending.state=state;assert.equal(validateGarm(v),v);assert.equal(v.write_blocked,true);}
 for(const state of ["confirmed","rejected","",null,1,{}]) {v.pending.state=state;assert.throws(()=>validateGarm(v),/unsupported/);}
});

const staged = {
  request_id: "11111111-1111-4111-8111-111111111111",
  repository_id: "22222222-2222-4222-8222-222222222222",
  pool_id: "33333333-3333-4333-8333-333333333333",
  provider_name: "scoped-provider",
  forge_endpoint: "private-forge",
  protocol: "stock-disabled-repository-pool-v1",
  pool_fingerprint: "a".repeat(64),
  spec_fingerprint: "b".repeat(64),
  observed_at: "2026-12-03T10:30:00.000000001Z",
  pool_disabled: true,
  activation_allowed: false,
};
test("standalone disabled pool stage read validates scope and projects only timestamp", () => {
  assert.deepEqual(validateDisabledPoolStageReview(staged), {observed_at: staged.observed_at});
  for (const patch of [{activation_allowed:true},{pool_disabled:false},{write_permit:"value"},
                       {repository_id:"other"},{observed_at:"never"},{observed_at:"2026-02-30T10:30:00Z"},{protocol:"other"},
                       {provider_name:"x\ny"},{pool_fingerprint:"missing"}]) {
    assert.throws(() => validateDisabledPoolStageReview({...staged, ...patch}), /unsupported/);
  }
});
test("stage capability is additive, true only, and rejects writable/discovery state", () => {
  const v = structuredClone(settings);
  v.writes_enabled = false;
  v.settings.writes_enabled = false;
  v.disabled_pool_stage_review_available = true;
  assert.equal(validateGarm(v), v);
  for (const patch of [{writes_enabled:true},{discovery_only:true},{maximum_reduction_only:true},
                       {disabled_pool_stage_review_available:false}]) {
    assert.throws(() => validateGarm({...v,...patch}), /unsupported/);
  }
  assert.throws(() => validateGarm({...v,settings:{...v.settings,writes_enabled:true}}), /unsupported/);
});
test("stage review uses one exact GET and suppresses a stale result after disconnect", async () => {
  let resolve;
  let calls = 0;
  const session = new ReadSession(async (url, options) => {
    if (url.endsWith("overview")) return {ok:true,status:200,json:async()=>overview};
    calls++;
    assert.equal(url,"/admin/api/v1/garm/disabled-pool-stage-review");
    assert.equal(options.method,"GET");
    assert.equal(options.body,undefined);
    assert.equal(options.headers.Authorization,`Bearer ${read}`);
    assert.equal(options.credentials,"omit");
    assert.equal(options.cache,"no-store");
    assert.equal(options.redirect,"error");
    if (calls === 1) return {ok:true,status:200,json:async()=>staged};
    return new Promise(done=>resolve=done);
  });
  await session.connect(read);
  assert.deepEqual(await session.disabledPoolStageSnapshot(), {observed_at:staged.observed_at});
  const pending = session.disabledPoolStageSnapshot();
  session.disconnect();
  resolve({ok:true,status:200,json:async()=>staged});
  await assert.rejects(pending, SessionEnded);
  assert.equal(calls,2);
});

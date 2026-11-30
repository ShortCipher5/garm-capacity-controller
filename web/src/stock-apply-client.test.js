import test from 'node:test';
import assert from 'node:assert/strict';
import {ReadSession,SessionEnded} from './client.js';

const scope='ab'.repeat(32);
const operation={operation_id:'01'.repeat(16),scope,pool_id:'pool',repository_id:'repo',source:'checked-source',fingerprint:'checked-settings',observed:3,suggested:4,charged:2,direction:'increase',state:'proposed',drift:false,plan_expires_at:'2026-11-24T10:00:20Z',created_at:'2026-11-24T10:00:00Z',updated_at:'2026-11-24T10:00:00Z'};
const action=(action,enabled,reason)=>({action,enabled,...(reason?{reason}:{})});
const actions=[action('apply',false,'no_supported_adapter_implemented'),action('withdraw_proposal',true),action('pause',true),action('resume',false,'not_paused'),action('resolve_outcome',false,'receipt_resolution_unavailable'),action('rollback',false,'rollback_requires_original_outcome_and_current_state')];
const view={scope,state:'proposed',reason:'',paused:false,drift:false,operation,actions,
 charged:{runners:2,reason:'a proposal changes nothing upstream; the configured maximum and all existing runner charges remain fully counted'},
 capability:{supported:false,refusals:[{code:'stock_garm_v0_2_1_observe_only',detail:'stock_garm_v0_2_1'}]},resume:{lift_pause:false,lift_reason:'not_paused',ready:false,reason:'stock_garm_v0_2_1_observe_only'}};

// Disposable overview fixture establishes the normal read session.
const overview={mode:'experimental-ledger',management_enabled:false,policy_revision:'a'.repeat(64),experimental_provisioning_enabled:false,admission_ready:false,epoch:0,immutable_execution_plans:0,legacy_unplanned_reservations:0,legacy_source_preparations:0,observed_at:'2026-11-18T00:00:00Z',global:{budget:{cpu_millis:0,ram_mib:0,runners:0},allocated:{cpu_millis:0,ram_mib:0,runners:0}},hosts:[],pools:[],states:{},events:[]};

const session=fetcher=>new ReadSession(fetcher);
const connect=s=>s.connect('a'.repeat(64));

test('status read uses fixed endpoint and returns the validated snapshot',async()=>{
 const calls=[];
 const s=session(async(url,opt)=>{calls.push([url,opt]);if(url.endsWith('/overview'))return{ok:true,json:async()=>overview};return{ok:true,json:async()=>view};});
 await connect(s);
 const got=await s.stockApplySnapshot();
 assert.equal(got.state,'proposed');
 assert.equal(got.operation.suggested,4);
 assert.equal(calls[1][0],'/admin/api/v1/stock-apply');
 assert.equal(calls[1][1].method,'GET');
 assert.equal(calls[1][1].credentials,'omit');
});

test('late disconnect response cannot restore state',async()=>{
 let finish;const calls=[];
 const s=session(async(url,opt)=>{calls.push([url,opt]);if(url.endsWith('/overview'))return{ok:true,json:async()=>overview};return new Promise(r=>finish=r);});
 await connect(s);
 const pending=s.stockApplySnapshot();
 s.disconnect();
 finish({ok:true,json:async()=>view});
 await assert.rejects(pending,SessionEnded);
 assert.equal(calls[1][1].signal.aborted,true);
});

test('authorization loss remains fenced',async()=>{
 const s=session(async url=>url.endsWith('/overview')?{ok:true,json:async()=>overview}:{status:401,ok:false});
 await connect(s);
 await assert.rejects(s.stockApplySnapshot(),/authorization ended/);
 await assert.rejects(s.stockApplySnapshot(),SessionEnded);
});

test('mutating actions claimed enabled collapse to the conservative unavailable view',async()=>{
 const s=session(async url=>url.endsWith('/overview')?{ok:true,json:async()=>overview}:{ok:true,json:async()=>({...view,actions:actions.map(a=>a.action==='apply'?{...a,enabled:true}:a)})});
 await connect(s);
 const got=await s.stockApplySnapshot();
 assert.equal(got.state,'unavailable');
 assert.equal(got.reason,'view_unavailable');
 assert.equal(got.operation,null);
});

test('malformed status payload collapses to the conservative unavailable view',async()=>{
 const s=session(async url=>url.endsWith('/overview')?{ok:true,json:async()=>overview}:{ok:true,json:async()=>({state:'ready'})});
 await connect(s);
 const got=await s.stockApplySnapshot();
 assert.equal(got.state,'unavailable');
 assert.equal(got.reason,'view_unavailable');
});

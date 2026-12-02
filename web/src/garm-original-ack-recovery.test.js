import test from "node:test";
import assert from "node:assert/strict";
import {confirmOriginalRegistrationReadback,validateGarm} from "./garm-client.js";

const token="c".repeat(64);
const receipt="9af2a305-ee23-8426-b0cb-efbb58f1b5c8";
const path="/admin/api/v1/garm/repository-original-ack-readback";
const success={recorded_original_ack_readback:true,activation_allowed:false};

test("the explicit operator action is one bodyless request for the previously reviewed fixed operation",async()=>{
  let count=0;
  const view=await confirmOriginalRegistrationReadback(token,receipt,{fetcher:async(url,options)=>{
    count++;
    assert.equal(url,path);
    assert.equal(options.method,"POST");
    assert.equal(options.body,undefined);
    assert.equal(options.headers.Authorization,"Bearer "+token);
    assert.equal(options.headers["If-Match"],'"'+receipt+'"');
    assert.equal(options.credentials,"omit");
    assert.equal(options.cache,"no-store");
    assert.equal(options.redirect,"error");
    return {ok:true,status:200,json:async()=>success};
  }});
  assert.equal(count,1);
  assert.deepEqual(view,success);
  for(const bad of ["","010","00000000-0000-0000-0000-000000000000"]){
    await assert.rejects(confirmOriginalRegistrationReadback(token,bad,{fetcher:()=>assert.fail("bad condition was sent")}));
  }
});

test("an unauthorized, stale, ambiguous, or activation-claim response is not confirmed or retried",async()=>{
  let calls=0;
  for(const status of [401,412,503]){
    await assert.rejects(confirmOriginalRegistrationReadback(token,receipt,{fetcher:async()=>{
      calls++;return {ok:false,status,json:async()=>({secret:"private backend detail"})};
    }}),e=>!e.message.includes("private"));
  }
  for(const response of [{...success,activation_allowed:true},{...success,secret:"bad"},{}]){
    await assert.rejects(confirmOriginalRegistrationReadback(token,receipt,{fetcher:async()=>{
      calls++;return {ok:true,status:200,json:async()=>response};
    }}));
  }
  assert.equal(calls,6);
});

test("status availability can only describe the opted-in pending originally acknowledged repository",()=>{
  const good={settings_available:true,writes_enabled:false,write_blocked:true,history_truncated:false,history:[],
    settings:{pools:[],repositories:[],writes_enabled:false},
    pending:{request_id:receipt,kind:"repository",state:"unknown",target:"outside current scope",started_at:"2026-11-01T10:00:00Z",
    resolution_available:false,registration_origin_recovery:"recent_history_ack_readback_unconfirmed",original_ack_readback_available:true}};
  assert.equal(validateGarm(good),good);
  for(const mutate of [x=>x.pending.registration_origin_recovery="recent_history_ack_not_recorded",x=>x.pending.kind="pool",
    x=>x.pending.state="confirmed",x=>x.pending.resolution_available=true,x=>x.write_blocked=false,x=>x.writes_enabled=true]){
    const bad=structuredClone(good);mutate(bad);
    assert.throws(()=>validateGarm(bad),/unsupported/i);
  }
});

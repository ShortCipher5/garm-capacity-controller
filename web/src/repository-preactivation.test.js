import test from "node:test";
import assert from "node:assert/strict";
import {ReadSession, SessionEnded} from "./client.js";
import {validateGarm, validateRepositoryPreactivation} from "./garm-client.js";

const route = "/admin/api/v1/garm/repository-preactivation-review";
const read = "a".repeat(64);
const resources = {cpu_millis:0,ram_mib:0,runners:0};
const overview = {mode:"experimental-ledger",management_enabled:false,policy_revision:"f".repeat(64),
  experimental_provisioning_enabled:false,admission_ready:false,epoch:0,immutable_execution_plans:0,
  legacy_unplanned_reservations:0,legacy_source_preparations:0,observed_at:"2026-01-01T00:00:00Z",
  global:{budget:resources,allocated:resources},hosts:[],pools:[],events:[],states:{}};
const result = {registration_acknowledged:true,pool_disabled:true,activation_allowed:false,pool_observed_at:"2026-01-01T00:00:00.123456789Z"};
const snapshot = {settings_available:false,writes_enabled:false,write_blocked:false,history:[],
  history_truncated:false,settings:{writes_enabled:false,pools:[],repositories:[]}};
const response = (v, code=200) => ({ok:code===200,status:code,json:async()=>v});
const sessionOf = async (fetcher) => {
  const session = new ReadSession((path, options) => path.endsWith("/overview") ? response(overview) : fetcher(path,options));
  await session.connect(read);
  return session;
};

test("operator review is one fixed read-token GET and accepts only a nonauthoritative response", async () => {
  let calls = 0;
  const s = await sessionOf((path, o) => {
    calls++;
    assert.equal(path, route);
    assert.equal(o.method, "GET");
    assert.equal(o.headers.Authorization, "Bearer " + read);
    assert.equal(o.credentials, "omit");
    assert.equal(o.redirect, "error");
    assert.equal(o.cache, "no-store");
    assert.equal(o.body, undefined);
    return response(result);
  });
  assert.equal(calls,0);
  assert.deepEqual(await s.repositoryPreactivationSnapshot(),result);
  assert.equal(calls,1);
  for(const bad of [{...result,activation_allowed:true},{...result,pool_disabled:false},{...result,secret:"unexpected"},
    {...result,pool_observed_at:"invalid"},{...result,registration_acknowledged:1}]) {
    assert.throws(()=>validateRepositoryPreactivation(bad),/unsupported/);
  }
  assert.equal(validateGarm({...snapshot,repository_preactivation_review_available:true}).repository_preactivation_review_available,true);
  for (const bad of [{...snapshot,repository_preactivation_review_available:"true"},
    {...snapshot,writes_enabled:true,repository_preactivation_review_available:true},
    {...snapshot,discovery_only:true,repository_preactivation_review_available:true}]) {
    assert.throws(()=>validateGarm(bad),/unsupported/);
  }
});

test("late review responses cannot cross cancellation, supersession, or disconnect", async () => {
  let complete;
  const requests = [];
  const s = await sessionOf((path, options) => {
    if (path === "/admin/api/v1/garm") return response(snapshot);
    requests.push(options.signal);
    return new Promise(resolve => { complete = resolve; });
  });
  const abort = new AbortController();
  let pending = s.repositoryPreactivationSnapshot({signal:abort.signal});
  const old = complete;
  const after = s.repositoryPreactivationSnapshot();
  assert.equal(requests[0].aborted,true);
  old(response(result));
  await assert.rejects(pending,SessionEnded);
  assert.deepEqual(await s.garmSnapshot(),snapshot);
  assert.equal(requests[1].aborted,false);
  complete(response(result));
  assert.deepEqual(await after,result);
  pending = s.repositoryPreactivationSnapshot({signal:abort.signal});
  abort.abort();
  complete(response(result));
  await assert.rejects(pending,/unavailable/);
  assert.equal(requests[2].aborted,true);
  pending = s.repositoryPreactivationSnapshot();
  s.disconnect();
  complete(response(result));
  await assert.rejects(pending,SessionEnded);
  assert.equal(requests[3].aborted,true);
});

test("read authorization expiry clears the session and private backend details are not shown", async () => {
  const blocked = await sessionOf(()=> response({error:"private diagnostic"},503));
  await assert.rejects(blocked.repositoryPreactivationSnapshot(),e=>!e.message.includes("private"));
  const expired = await sessionOf(()=> response({},401));
  await assert.rejects(expired.repositoryPreactivationSnapshot(),/authorization ended/);
  await assert.rejects(expired.garmSnapshot(), SessionEnded);
});

import assert from "node:assert/strict";
import test from "node:test";
import {validateFleetScopes} from "./fleet-scopes.js";

test("scope review preserves exact enrollment sequences and safe positive limits",()=>{
  const row={host:"host-a",pool_id:"pool",group_id:"group",repository_id:"repo",size_profile:"small",host_mode:"enabled",
    repository_limit:0,pool_limit:0,max_runners:2,status:"ready_to_enable",activation_sequence:"9007199254740993",
    host_binding_sequence:"2",owner_binding_sequence:"3",profile_sequence:"4",review_sha256:"a".repeat(64)};
  const valid={generation:1,revision:5,scopes:[row]};
  assert.deepEqual(validateFleetScopes(valid),valid);
  for (const delta of [{status:"unknown"},{max_runners:0},{pool_limit:1},{host_binding_sequence:2},{review_sha256:""},{repository_id:""}]) {
    assert.throws(()=>validateFleetScopes({...valid,scopes:[{...row,...delta}]}));
  }
  assert.throws(()=>validateFleetScopes({...valid,scopes:[row,row]}));
  assert.throws(()=>validateFleetScopes({...valid,revision:Number.MAX_SAFE_INTEGER+1}));
});

test("first-generation rows carry an original commissioning receipt before physical enrollment",()=>{
 const row={host:"new",group_id:"group",repository_id:"repo",pool_id:"pool",size_profile:"small",host_mode:"enabled",repository_limit:0,pool_limit:0,max_runners:1,
  status:"ready_to_enable_first_birth",activation_sequence:"53",host_binding_sequence:"",owner_binding_sequence:"",profile_sequence:"",birth_receipt_sha256:"a".repeat(64),review_sha256:"b".repeat(64)};
 const view={generation:1,revision:2,scopes:[row]};
 assert.equal(validateFleetScopes(view),view);
 assert.throws(()=>validateFleetScopes({...view,scopes:[{...row,birth_receipt_sha256:undefined}]}));
 assert.throws(()=>validateFleetScopes({...view,scopes:[{...row,profile_sequence:"9"}]}));
});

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

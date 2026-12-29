import test from "node:test";
import assert from "node:assert/strict";
import {writeScope,uncertainWrite} from "./write-recovery.js";

test("lost write reference requires fresh authority on the same site and generation",()=>{
  const cap={site:"site-a",generation:1,role:"fleet_operator"};
  const view={generation:1};
  const record={operation:"op-1",scope:writeScope(cap,view)};
  assert.match(uncertainWrite(record,writeScope(cap,view),view),/op-1/);
  for(const patch of [{generation:2},{site:"site-b"},{role:"developer"}]){
    assert.equal(uncertainWrite(record,writeScope({...cap,...patch},view),view),"");
  }
  assert.equal(uncertainWrite(record,"",view),"");
});

test("delegated recovery only names operations visible in fresh scope history",()=>{
  const cap={site:"site-a",generation:1,role:"repository_admin"};
  const v={generation:1,role:cap.role,scope:"scope-a"};
  const record={operation:"op-2",scope:writeScope(cap,v)};
  assert.doesNotMatch(uncertainWrite(record,record.scope,v),/op-2/);
  const refreshed={...v,history:[{operation:"op-2"}]};
  assert.match(uncertainWrite(record,writeScope(cap,refreshed),refreshed),/op-2/);
  assert.equal(uncertainWrite(record,writeScope(cap,{...v,scope:"scope-b"}),refreshed),"");
});

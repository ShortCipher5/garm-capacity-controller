import test from "node:test";
import assert from "node:assert/strict";
import {ageAt,handover,resumeHandover} from "./recovery-handover.js";

test("handover preserves order without granting authority or leaking identities",()=>{
  const a="a".repeat(64),b="b".repeat(64);
  const view={revision:"c".repeat(64),offset:0,evidence:[{reference:a},{reference:b}],
    candidates:[{host:"synthetic",charge:"original",review:"secret-review"}]};
  const file=handover(view,[b,a]);
  assert.deepEqual(file,{version:1,revision:view.revision,offset:0,order:[b,a]});
  assert.deepEqual(resumeHandover(view,file),[b,a]);
  for(const change of [{revision:"d".repeat(64)},{offset:100},{order:[a,a]},{order:["e".repeat(64)]},{action:"start"},{order:[]}]){
    assert.throws(()=>resumeHandover(view,{...file,...change}));
  }
  assert.throws(()=>resumeHandover({...view,evidence:[]},file));
});

test("age uses writer observation and never guesses a missing timestamp",()=>{
  const at="2026-01-01T00:00:10Z";
  assert.equal(ageAt(at,"2026-01-01T00:00:01Z"),"9 s");
  assert.equal(ageAt(at,undefined),"unknown");
  assert.equal(ageAt(at,"2026-01-01T00:01:01Z"),"unknown");
});

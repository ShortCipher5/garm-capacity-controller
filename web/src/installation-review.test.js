import {test} from "node:test";
import assert from "node:assert/strict";
import f from "./installation-example.js";
import {installationDiff,onboardingReceipt} from "./installation-review.js";

test("identical names never transfer usage, selection or authority",()=>{
  const before=structuredClone(f.previous);
  const d=installationDiff(f.previous,f.candidate,f.usage);
  assert.deepEqual(d.gained.map(r=>r.id),["103"]);
  assert.deepEqual(d.lost.map(r=>r.id),["102"]);
  assert.equal(d.changes[0].proposed.name,"build-next");
  assert.equal(d.changes[1].historical,1);
  assert.equal(d.changes[1].state,"name reused");
  assert.equal(installationDiff(f.previous,[{...before[0],owner_id:"13"}]).changes[0].proposed,null);
  assert.deepEqual(f.previous,before);
});
test("receipt expires on revision change and omits raw identity",()=>{
  const [a,b]=f.previous;
  const out=onboardingReceipt(1,a,f.evidence);
  assert.equal(out.firstUnresolved,null);
  assert.equal(onboardingReceipt(1,b,f.evidence).firstUnresolved,"discovery");
  assert.equal(onboardingReceipt(1,a,{...f.evidence,route:null}).firstUnresolved,"route");
  assert.ok(onboardingReceipt(2,a,f.evidence).checks.every(c=>c.status==="expired"));
  for(const value of ["101","red","build","one","42"])assert.ok(!JSON.stringify(out).includes('"'+value+'"'));
});

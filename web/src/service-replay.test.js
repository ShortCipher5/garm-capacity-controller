import {test} from "node:test";
import assert from "node:assert/strict";
import {quotaComparison} from "./service-replay.js";

test("borrowing uses only the idle surplus and exposes one reader at a time",()=>{
  const busy=quotaComparison("busy");
  assert.deepEqual(busy,quotaComparison("busy"));
  const urgent=busy.find(r=>r.tier==="urgent");
  assert.equal(urgent.fixed.met,0);
  assert.equal(urgent.proposal.met,1);
  assert.equal(urgent.change,1);
  assert.equal(urgent.proposal.borrowed,1);
  const quiet=quotaComparison("quiet");
  assert.equal(quiet.reduce((n,row)=>n+row.fixed.demand,0),2);
  for(const row of quiet){
    assert.equal(row.fixed.met,row.proposal.met);
    assert.equal(row.proposal.borrowed,0);
    assert.equal(row.proposal.longest,0);
  }
  assert.doesNotMatch(JSON.stringify(quiet),/busy|arrival|duration/);
  assert.throws(()=>quotaComparison("all"));
});

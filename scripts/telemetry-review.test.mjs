import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {review} from "./telemetry-review.mjs";

const fixture = () => JSON.parse(readFileSync(new URL("./telemetry.json", import.meta.url),"utf8"));

test("a late low value cannot recover an active incident",()=>{
  const f=fixture();
  const [fast,slow]=review(f).comparisons;
  assert.equal(fast.repeated,1);
  assert.equal(fast.falseAlerts,1);
  assert.deepEqual(slow.noticeSeconds,[2,3]);
  assert.equal(slow.missed,0);
  assert.deepEqual(slow.transitions.filter(t=>t.state==="resolved"),[{state:"resolved",at:21}]);
  assert.equal(slow.transitions.find(t=>t.state==="resolved").at,21);
  f.events=f.events.slice(0,5);
  assert.equal(review(f).comparisons[1].state,"active");
});

test("bounded producer aggregates reconcile during repository churn",()=>{
  const f=fixture();
  f.events=Array.from({length:10000},(_,id)=>({role:"writer",at:id,ingested:id+1,
    id,value:0,repository:"private-"+id}));
  f.events.push(f.events.at(-1),{role:"private-agent"},
    {role:"gateway",at:10002,ingested:10001,id:7,value:0});
  const r=review(f);
  assert.equal(Object.keys(r.series).length,4);
  assert.equal(r.seriesBudget,32);
  assert.equal(r.series.writer.delayed,10000);
  assert.deepEqual(r.totals,{accepted:10000,rejected:1,duplicate:1,late:0,skew:1});
  assert.equal(Object.values(r.totals).reduce((a,b)=>a+b),r.input);
  assert.ok(!JSON.stringify(r).includes("private"));
});

test("delivery delay cannot establish sustained pressure or mask a source gap",()=>{
  const f=fixture();
  f.events=[[1,1],[2,5],[8,8],[10,10]].map(([at,ingested],id)=>
    ({role:"observer",id,at,ingested,value:90}));
  const slow=review(f).comparisons[1];
  assert.deepEqual(slow.transitions.filter(x=>x.state==="active"),[{state:"active",at:10}]);
  assert.ok(slow.transitions.some(x=>x.state==="unknown"));
});

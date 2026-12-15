import test from "node:test";
import assert from "node:assert/strict";
import { readFairUse } from "./fair-use.js";

test("reviewed CPU windows preserve units and optional values", () => {
  const p = readFairUse(
    new Map(
      Object.entries({
        windowRules: "15=80, 180=50.25",
        quota_millis: "2000",
        preferred_bp: "80",
        burst_seconds: "30",
        minimum_memory_mib: "2048",
        reserve_bp: "2.5",
      }),
    ),
  );
  assert.deepEqual(p, {
    windows: [
      { minutes: 15, limit_bp: 8000 },
      { minutes: 180, limit_bp: 5025 },
    ],
    quota_millis: 2000,
    preferred_bp: 8000,
    burst_seconds: 30,
    minimum_memory_mib: 2048,
    reserve_bp: 250,
  });
});
test("missing or duplicate windows cannot silently clear an admission hold", () => {
  for (const windowRules of [
    "",
    "180=50,180=20",
    "5=0",
    "6=10.036",
    "1441=75",
    "60=101",
  ])
    assert.throws(() => readFairUse(new Map([["windowRules", windowRules]])));
  assert.throws(() =>
    readFairUse(
      new Map([
        ["windowRules", "60=80"],
        ["burst_seconds", "60"],
      ]),
    ),
  );
  assert.equal(readFairUse(new Map([["disableFair", "on"]])), null);
});

test("enforcement policy records CPU definition, physical heavy limit and recovery units", () => {
  const draft = new Map(Object.entries({
    windowRules: "180=50", cpuMode: "enforce", cpuAccounting: "executing",
    heavy_cpu_millis: "3000", heavy_max: "2", reserve_bp: "5",
    recovery_bp: "85", stabilize_seconds: "120",
  }));
  assert.deepEqual(readFairUse(draft), {
    windows: [{ minutes: 180, limit_bp: 5000 }], mode: "enforce", accounting: "executing",
    heavy_cpu_millis: 3000, heavy_max: 2, reserve_bp: 500, recovery_bp: 8500, stabilize_seconds: 120,
  });
  draft.set("recovery_bp", "96");
  assert.throws(() => readFairUse(draft));
  draft.set("recovery_bp", "85");
  draft.delete("heavy_max");
  assert.throws(() => readFairUse(draft));
});

test("dedicated-first preference requires an explicit selection", () => {
  const form = new Map([["windowRules", "180=50"]]);
  assert.equal(readFairUse(form).prefer_dedicated, undefined);
  form.set("preferDedicated", "on");
  assert.equal(readFairUse(form).prefer_dedicated, true);
});

test("weighted quotas distinguish prior usage from new borrowed bandwidth",async()=>{
  const {distribution}=await import("./fair-use.js");
  const report={dir_slices:[{weight:3},{weight:1}],applied_millis:11000,floor_millis:100,
    shares_millis:[9000,2000],usage_millis:[5000,250],prior_millis:[5500,5500]};
  assert.deepEqual(distribution(report).map(r=>[r.change,r.unused]),[[775,500],[-775,5250]]);
  assert.equal(distribution({...report,usage_millis:null})[0].used,null);
  assert.deepEqual(distribution({...report,shares_millis:[9000,2001]}),[]);
});

import { steadyHeadroom } from "./fair-use.js";
test("sustained scenario respects equality, reserve, existing quota and competing load",()=>{
  const p={instant_bp:10000,preferred_bp:8000,windows:[{minutes:15,limit_bp:9000},{minutes:180,limit_bp:5000}]};
  assert.deepEqual(steadyHeadroom(p,12000,1000,1000),{binding:"180 minute window",effective:12000,available:4999,loads:4});
  assert.equal(steadyHeadroom({...p,reserve_bp:1000,quota_millis:4000},12000,800,1000).loads,0);
  assert.equal(steadyHeadroom(p,4000,2500,100).available,0);
  assert.equal(steadyHeadroom(p,0,0,100),null);
});

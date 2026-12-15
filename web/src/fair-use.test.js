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

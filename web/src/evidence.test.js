import test from "node:test";
import assert from "node:assert/strict";
import { calendar, backtest, phases } from "./evidence.js";
import { rateTrend, incidentGroups } from "./daily.js";
import { matchWait } from "./operations.js";
const rows = Array.from({ length: 6 }, (_, i) => ({
  run_id: String(i + 1),
  started_at: new Date((i + 1) * 60000).toISOString(),
  completed_at: new Date((i + 1) * 60000 + 4000).toISOString(),
  execution_ns: "4000000000",
  conclusion: "success",
  measured: {
    window_ns: "4000000000",
    cpu: { covered_ns: "3900000000", peak_interval_millicpu: "500" },
    ram: { sample_peak_bytes: "1048576" },
    disk: {
      version: "disk-measured/v2",
      state: "verified",
      used: { sample_peak_bytes: "1048576" },
    },
  },
}));
test("reviewed samples need distinct runs, coverage and an independent held-out result", () => {
  const limits = [600, 2, 2];
  assert.match(backtest(rows, limits), /Held-out peaks fit/);
  assert.match(backtest(rows.slice(1), limits), /Need six/);
  assert.match(backtest([...rows, rows[0]], limits), /Ambiguous/);
  const high = structuredClone(rows);
  high[5].measured.cpu.peak_interval_millicpu = "501";
  assert.match(backtest(high, limits), /miss/);
  high[5].measured.cpu.covered_ns = "5";
  assert.match(backtest(high, limits), /Incomplete/);
  assert.equal(calendar(rows, false)[0].count, 6);
  assert.equal(phases["Runner registration"](rows[0]), null);
});
test("do not forecast sparse or flat storage, or group unrelated servers", () => {
  const readings = [100, 90, 80].map((value, i) => ({ at: i * 60000, value }));
  assert.equal(rateTrend(readings), 480000);
  assert.equal(rateTrend([...readings, { at: 200000, value: 80 }]), null);
  assert.equal(rateTrend([...readings, { at: 510000, value: 10 }]), null);
  assert.equal(
    incidentGroups([{ scope: "a" }, { scope: "b" }, { scope: "a" }]).length,
    2,
  );
});
test("use newest original decision only for an unambiguous queued job", () => {
  const j = { job: "3", repo: "2", workflow: "4" };
  const waits = ["01", "02"].map((s) => ({
    job_id: "3",
    repository_id: "2",
    workflow_id: "4",
    observed_at: "2026-01-" + s + "T01:00:00Z",
  }));
  assert.equal(matchWait(j, waits, [j])[0], waits[1]);
  assert.deepEqual(matchWait(j, waits, [j, j]), []);
  assert.deepEqual(matchWait(j, waits, [{ ...j, job: "4" }]), []);
});
import { costReport, overheadCosts } from "./resource-report.js";
test("the monthly slot cost reconciles to cents including observed failure and assumed overhead", () => {
  const now = Date.parse("2026-03-01T00:00:00Z");
  const job = {
    server: "host",
    source: "demo",
    repository_id: "1",
    workflow_id: "20",
    started_at: new Date(now - 3600000).toISOString(),
    completed_at: new Date(now).toISOString(),
    execution_ns: "3600000000000",
    conclusion: "failure",
  };
  const cost = costReport([job], "host", "720", 1, "slots", now);
  const result = overheadCosts(cost, 1, {
    prepared: "2.500",
    held: "",
    idle: "3",
  });
  assert.equal(cost.rows[0].cents, 100n);
  assert.equal(result.rows.length, 2);
  assert.equal(result.remaining, "71350");
  assert.equal(overheadCosts(cost, 1, { prepared: "720" }), null);
  assert.equal(overheadCosts(cost, 1, { held: "-1" }), null);
});
import { coverageByRepository } from "./evidence.js";
test("repository coverage compares CPU over matched time and never sums concurrent peaks", () => {
  const a = {
    ...rows[0],
    source: "demo",
    repository_id: "1",
    allocated_millicpu: "1000",
    allocated_ram_mib: "2",
    allocated_disk_mib: "4",
    measured: {
      ...rows[0].measured,
      cpu: { covered_ns: "2000000000", average_millicpu: "250" },
    },
  };
  assert.deepEqual(
    coverageByRepository([
      a,
      a,
      { ...a, measured: null },
      { ...a, measured: null },
    ]),
    [["demo/1", 4, 2, "25%", "25%", "50.0% (2)", "25.0% (2)"]],
  );
});

import test from "node:test";
import assert from "node:assert/strict";
import { historyTrace, model, screen } from "./history-replay.js";

const jobs = ["a", "a", "b"].map((id, i) => ({
  source: "demo",
  server: "one",
  repository_id: id,
  profile: i === 2 ? "heavy" : "small",
  revision: "2",
  started_at: "2026-10-01T10:00:01Z",
  completed_at: "2026-10-01T10:00:11Z",
  execution_ns: "10000000000",
  queue: { basis: "observed_endpoints", nanoseconds: "1000000000" },
  allocated_millicpu: i === 2 ? "4000" : "1000",
  allocated_ram_mib: "1000",
  allocated_disk_mib: "1000",
  conclusion: "success",
}));
const trace = historyTrace(jobs, "one"),
  budget = [4000, 6000, 6000, 2],
  base = { cap: 2, groupCap: 2 };
test("fixed durations and mixed sizes bind CPU, cloned capacity needs a raised ceiling", () => {
  const reference = model(trace, budget, base);
  assert.equal(reference.completed, 3);
  assert.equal(reference.byRepo[1].worst, 10);
  assert.ok(reference.blocks.includes("Shared ceiling"));
  assert.ok(
    model(trace, budget, { ...base, groupCap: 3 }).blocks.includes("CPU"),
  );
  assert.equal(
    model(trace, budget, { ...base, priority: "demo/b" }).byRepo[1].worst,
    0,
  );
  assert.equal(
    model(trace, budget, { ...base, priority: "demo/b", cap: 0 }).unserved,
    1,
  );
  assert.equal(
    model(trace, budget, { ...base, clone: true }).byRepo[1].worst,
    10,
  );
  assert.equal(
    model(trace, budget, { ...base, clone: true, groupCap: 4 }).byRepo[1].worst,
    0,
  );
  assert.equal(model(trace, [4000, 6000, 999, 2], base).unserved, 3);
  assert.equal(
    model(trace, budget, {
      ...base,
      resize: { profile: trace[0].profile, size: [5000, 1000, 1000, 1] },
    }).unserved,
    2,
  );
});
test("standby blocks an incompatible sibling, supports one exact route and never exceeds the budget", () => {
  const result = model(trace, budget, {
    ...base,
    cold: 10,
    ready: 1,
    standby: { repo: "demo/a", profile: trace[0].profile },
  });
  assert.equal(result.warm, 1);
  assert.equal(result.unserved, 1);
  assert.ok(result.utilization <= 1);
  assert.equal(
    model(trace, budget, {
      ...base,
      standby: { repo: "demo/b", profile: trace[0].profile },
    }),
    null,
  );
});
test("uncertain assignments, queue bounds and sizing holdout stay separate", () => {
  const bounds = {
    ...jobs[0],
    queue: { ...jobs[0].queue, basis: "observed_lower_bound" },
  };
  assert.equal(
    historyTrace(
      [...jobs, bounds, { ...jobs[0], assignment_conflict: true }],
      "one",
    ).length,
    3,
  );
  assert.equal(historyTrace([bounds], "one", true)[0].exact, false);
  const sample = historyTrace(
    [jobs[0], { ...jobs[1], conclusion: "failure" }],
    "one",
  );
  const review = screen(
    sample,
    trace[0].profile,
    [2000, 1000, 1000, 1],
    () => undefined,
  );
  assert.deepEqual(review, [
    { total: 1, risk: 0, unknown: 1 },
    { total: 1, risk: 1, unknown: 0 },
  ]);
});
test("withdrawn slots leave supply and an incompatible route cannot borrow a prepared slot", () => {
  const single = [4000, 6000, 6000, 1],
    machines = [single, single];
  const a = { ...trace[0], routes: [0] },
    b = { ...trace[1], routes: [1] };
  assert.equal(
    model([b], single, { ...base, machines, withdrawn: [0] }).utilization,
    1,
  );
  const standby = { repo: a.repo, profile: a.profile };
  const result = model([a, b], single, {
    ...base,
    machines,
    groupCap: 1,
    standby,
  });
  assert.equal(result.warm, 1);
  assert.equal(result.unserved, 1);
  assert.equal(
    model([a, b], single, { ...base, machines, withdrawn: [0], standby }),
    null,
  );
});
test("heterogeneous choices preserve the only heavy route and never invent access", () => {
  const big = [12000, 24576, 240000, 3],
    small = [4000, 8192, 80000, 2];
  const options = { ...base, machines: [big, small], weighted: true };
  const jobs = [
    { ...trace[0], size: [3000, 1000, 1000, 1], routes: [0, 1] },
    { ...trace[2], size: [11000, 1000, 1000, 1], routes: [0] },
  ];
  assert.equal(model(jobs, big, options).byRepo[1].worst, 10);
  for (const strategy of ["best", "preserve"])
    assert.deepEqual(
      model(jobs, big, { ...options, strategy }).placements.map((x) => [
        x.host,
        x.wait,
      ]),
      [
        [1, 0],
        [0, 0],
      ],
    );
  assert.equal(model(jobs, big, { ...options, withdrawn: [0] }).unserved, 1);
  const result = model(jobs, big, {
    ...options,
    withdrawn: [0],
    clone: true,
    delay: 15,
    addition: big,
  });
  assert.equal(result.placements[1].wait, 15);
});
test("timed capacity holds expire without inventing warm hits or losing urgent work", () => {
  const t = trace[0].at;
  const jobs = [
    { ...trace[2], at: t },
    { ...trace[0], at: t + 60000 },
  ];
  const result = model(jobs, budget, {
    ...base,
    groupCap: 1,
    cold: 2,
    standby: { repo: "demo/a", profile: trace[0].profile },
    windowHold: { start: t, end: t + 30000 },
  });
  assert.equal(result.placements[0].wait, 32);
  assert.equal(result.unused, 30);
  assert.equal(result.warm, 0);
});
test("overlapping memberships share a physical slot, repository cap and group ceilings", () => {
  const both = [...trace, { ...trace[2], repo: "demo/c" }].map((j, i) => ({
    ...j,
    group: i % 2 ? "blue" : "green",
    ceiling: 1,
    cap: 1,
  }));
  const r = model(both, budget, { ...base, multiple: true, weighted: true });
  assert.equal(r.byGroup.length, 2);
  assert.equal(r.byRepo.length, 3);
  assert.equal(r.completed, 4);
  assert.ok(r.byRepo[0].worst >= 10);
  assert.equal(new Set(r.placements.map((j) => j.index)).size, 4);
});
test("site loss strands work even when another site has unapproved free capacity", () => {
  const machines = [budget, budget, budget];
  const scenario = trace.map((j, i) => ({
    ...j,
    routes: i === 2 ? [0, 1] : [1, 2],
  }));
  const result = model(scenario, budget, {
    ...base,
    machines,
    withdrawn: [0, 1],
  });
  assert.equal(result.unserved, 1);
  assert.equal(result.placements[2].host, undefined);
  assert.match(result.placements[2].reason, /Route/);
  assert.equal(result.placements[1].host, 2);
});

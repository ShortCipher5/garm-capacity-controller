import test from "node:test";
import assert from "node:assert/strict";
import {
  coverageReason,
  experiment,
  periods,
  phaseReview,
  pressureRanking,
  storage,
  outcome,
} from "./workload-study.js";
import { jobEvidence, residency } from "./observation-review.js";
import { snapshot, difference, validateReport, digestGroups } from "./shift.js";
const end = Date.parse("2026-12-01T00:00Z"),
  day = 86400000;
const job = (n, overrides = {}) => ({
  repository: "a",
  workflow: "w",
  logical_job: "compile",
  revision: "v1",
  matrix: "linux",
  run_id: "run-" + n,
  server: "one",
  attempt: 1,
  profile: "medium",
  profile_revision: "1",
  group: "shared",
  job: String(n),
  at: end - day * 1.5 + n * 1000,
  duration: 100,
  adequate: true,
  result: "success",
  resources: {},
  stats: {},
  conflicts: [],
  rows: [],
  ...overrides,
});
test("two periods retain disappeared cohorts, split cross-boundary time and reconcile exact retry attribution", () => {
  const list = [
    job(1),
    job(2, { at: end - day / 2, duration: 125 }),
    job(3, { at: end - day / 2, attempt: 2, result: "failure", duration: 15 }),
    job(4, { at: end - day / 2, attempt: null, duration: 7 }),
    job(5, { workflow: "removed" }),
    job(6, { at: end - day - 20000, workflow: "split" }),
  ];
  const rows = periods(list, end, 1);
  assert.equal(rows.length, 3);
  assert.equal(rows[0].after.failed, 15);
  assert.equal(rows[0].runtime, 25);
  assert.equal(rows[1].change, -100);
  assert.equal(rows[2].before.total, 20);
  for (const x of rows)
    assert.equal(x.volume + x.runtime + x.retry + x.unknown, x.change);
});
test("matched reruns retain one faster, one failed and one incomplete alternative", () => {
  const jobs = [1, 2, 3].flatMap((n) => [
    job(n),
    job(n, {
      profile: "small",
      attempt: 2,
      at: end - day,
      duration: 90,
      result: n === 2 ? "failure" : "success",
      adequate: n !== 3,
    }),
  ]);
  const review = experiment(jobs, '["medium","1"]', '["small","1"]', 10);
  assert.equal(review.rows.length, 3);
  assert.equal(review.count, 1);
  assert.equal(Math.round(review.median), -10);
  assert.equal(review.rollback, true);
  for (const key of ["matrix", "revision", "run_id", "server", "repository"])
    assert.equal(
      experiment(
        [jobs[0], { ...jobs[1], [key]: "changed" }],
        '["medium","1"]',
        '["small","1"]',
        10,
      ).rows.length,
      0,
    );
  assert.equal(coverageReason(jobs[0], end), "Comparable");
  assert.match(coverageReason(jobs[0], end + 31 * day), /Expired/);
  assert.match(coverageReason({ ...jobs[0], group: null }, end), /Incomplete/);
});
test("missing and conflicting phase clocks give no duration and a cancelled demand is not a full run", () => {
  const rows = ["queued", "started", "guest_ready", "cancelled"].map(
    (kind, i) => ({
      kind,
      job_id: "1",
      repository: "x",
      occurred_at: new Date(end - [4000, 2000, 3000, 1000][i]).toISOString(),
    }),
  );
  const [j] = jobEvidence(rows);
  assert.equal(phaseReview(j)[0][1], null);
  assert.match(phaseReview(j)[0][2], /Clock/);
  assert.equal(outcome(j), "cancelled");
  assert.equal(j.duration, undefined);
});
test("closed reservation minus execution and cleanup is charged once and exact cents reconcile", () => {
  const events = [
    "reserved",
    "execution_started",
    "completed",
    "cleanup",
    "released",
  ].map((kind, i) => ({
    kind,
    repository: "a",
    job_id: "1",
    request_id: "req",
    server: "h",
    occurred_at: new Date(end - (5 - i) * 10000).toISOString(),
    ...(i === 2 ? { result: "failure" } : {}),
    ...(i === 3 ? { until: new Date(end - 10000).toISOString() } : {}),
  }));
  const c = residency(events, "h", 1, 1, "86.40", end);
  assert.equal(c.successes, 0);
  assert.equal(
    c.ledger.reduce((n, r) => n + r.cents, c.residual),
    8640,
  );
  assert.equal(c.residual, 8636);
  assert.equal(
    residency(events.slice(0, 3), "h", 1, 1, "86.40", end).residual,
    8639,
  );
});
test("irregular storage observations require monotonic decline and current scope", () => {
  const e = [180, 115, 60, 0].map((s, i) => ({
    kind: "sample",
    server: "h",
    occurred_at: new Date(end - s * 1000).toISOString(),
    sample: {
      storage_available_bytes: 500 - i * 100,
      storage_total_bytes: 1000,
    },
  }));
  assert.equal(storage(e, end)[0].seconds, 120);
  assert.equal(storage(e, end + day)[0].seconds, null);
  e[1].sample.storage_available_bytes = 900;
  assert.equal(storage(e, end)[0].seconds, null);
});
test("private shift reconciles original obligations, missing sources and independent critical alerts", async () => {
  const data = {
    observed_at: new Date(end).toISOString(),
    hosts: [{ id: "private host" }],
    pools: [],
    events: [],
    policy_revision: "before",
    fleet_summary: {
      recent_lanes: [
        {
          request_key: "original",
          state: "released",
          release: { release_id: "receipt" },
        },
      ],
    },
  };
  const a = await snapshot(data, null, null, "example");
  assert.doesNotMatch(JSON.stringify(a), /private host|original|example/);
  const after = await snapshot(
    {
      ...data,
      hosts: [],
      policy_revision: "after",
      fleet_summary: {
        recent_lanes: [{ request_key: "original", state: "held" }],
      },
    },
    null,
    null,
    "example",
  );
  const states = difference(a, after).map((x) => x.state);
  assert.ok(states.some((x) => x.includes("Contradiction")));
  assert.ok(states.some((x) => x.includes("Missing")));
  assert.ok(states.some((x) => x.includes("Changed")));
  assert.throws(() => validateReport({ ...a, rows: [a.rows[0], a.rows[0]] }));
  assert.throws(() => difference(a, { ...after, site: "a".repeat(64) }));
  const one = {
    scope: "h",
    severity: "warning",
    opened: data.observed_at,
    ack: true,
  };
  const digest = digestGroups(
    [
      one,
      { ...one, severity: "critical", ack: false },
      { ...one, scope: "other" },
      { ...one, opened: new Date(end + day).toISOString() },
    ],
    15,
  );
  assert.equal(digest.length, 3);
  assert.equal(digest[0].length, 2);
});
import { backtest } from "./workload-study.js";
test("weekly holdout never trains on the later release, missing observation or downtime", () => {
  const readings = [1, 2, 9, 4].flatMap((n, w) =>
    [3, 2, 1, 0].map((i) => ({
      occurred_at: new Date(end - (3 - w) * 7 * day - i * 60000).toISOString(),
      sample: {
        storage_available_bytes: 1000 + n * i * 60,
        storage_total_bytes: 5000,
      },
    })),
  );
  const key = "storage_available_bytes";
  const r = backtest(readings, key);
  assert.equal(r.seasonal, 2);
  assert.equal(r.recentError, 5);
  assert.equal(r.seasonalError, 2);
  assert.equal(backtest(readings.slice(1), key), null);
  assert.equal(
    backtest(readings, key, [{ occurred_at: readings[6].occurred_at }]),
    null,
  );
});
test("rankings preserve zero, conflicting and absent observations with distinct coverage", () => {
  const jobs = [
    job(1, { wait: 0, duration: null }),
    job(2, { wait: 30, stats: { memory_bytes: { peak: 512 } } }),
    job(3, { wait: 1000, conflicts: ["attempt"] }),
    job(4, { repository: "b", duration: 3600 }),
  ];
  const [first, last] = pressureRanking(jobs, "repository", "wait");
  assert.equal(first.wait, 30);
  assert.equal(first.original.job, "2");
  assert.equal(first.count, 3);
  assert.deepEqual(first.counts, [1, 2, 1]);
  assert.equal(last.wait, undefined);
  assert.equal(pressureRanking(jobs, "server", "peak")[0].peak, 512);
  assert.equal(pressureRanking(jobs, "repository", "hours")[0].name, "b");
  assert.equal(
    pressureRanking(jobs.slice(0, 1), "workflow", "wait")[0].wait,
    0,
  );
});

import { explainPerformance, sizingReviews } from "./workload-study.js";
import { anomalyReview } from "./anomalies.js";

test("compare registration, cleanup and guest throttling independently, suppress reset counters", () => {
  const events = [];
  for (let i = 0; i < 6; i++) {
    const id = String(i);
    const base = job(i, { at: end - day + i * 200000 });
    const add = (kind, offset, extra = {}) =>
      events.push({
        ...base,
        job_id: id,
        kind,
        occurred_at: new Date(base.at + offset * 1000).toISOString(),
        source: "fixture",
        confidence: "provider",
        runner_id: "runner-" + id,
        request_id: "req-" + id,
        ...extra,
      });
    const delay = i === 5 ? 30 : 2;
    add("guest_ready", -1 - delay);
    add("registered", -1);
    add("execution_started", 0);
    add("completed", 100, { result: "success" });
    add("cleanup", 100);
    add("terminated", 100 + delay);
    add("started_observed", -1 - delay);
    add("registration_observed", -1);
    add("released", 100 + delay);
    for (let n = 0; n <= 10; n++)
      add("sample", 10 * n, { sample: { throttled_nanos: n * delay * 1e8 } });
  }
  const j = jobEvidence(events);
  const scores = anomalyReview(j, end).get(j[0]);
  assert.deepEqual(
    scores.filter((s) => s.flagged).map((s) => s.label),
    [
      "Registration s",
      "Cleanup s",
      "DIR start to registration s",
      "Completion to release s",
      "Guest throttle s",
    ],
  );
  assert.match(
    explainPerformance(j[0], scores).join(" "),
    /Guest CPU throttling/,
  );
  const prepared=jobEvidence([...events,{...events.at(-1),kind:"prepared_hit",sample:undefined}]);
  assert.ok(!anomalyReview(prepared,end).get(prepared[0]).some(s=>s.label.includes("egistration")));
  events.at(-1).sample.throttled_nanos = 1;
  const reset = jobEvidence(events);
  assert.equal(
    anomalyReview(reset, end)
      .get(reset[0])
      .some((s) => s.label === "Guest throttle s"),
    false,
  );
});

test("sizing requires independent execution, consistent host, held-out fit and adequate measurements", () => {
  const list = Array.from({ length: 6 }, (_, i) =>
    job(i, {
      at: end - day + i * 200000,
      resources: { cpu_millis: 1000, memory_bytes: 2000, disk_bytes: 3000 },
      stats: {
        cpu_millis: { peak: 400 },
        memory_bytes: { peak: 700 },
        disk_bytes: { peak: 400 },
      },
    }),
  );
  assert.match(sizingReviews(list, end)[0].reason, /smaller/);
  for (const change of [
    { server: "other" },
    { attempt: 2 },
    { run_id: list[0].run_id },
    { rows: [{ synthetic: true }] },
    { adequate: false },
    { stats: { ...list[5].stats, throttled_nanos: { delta: 1 } } },
  ]) {
    assert.equal(
      sizingReviews([...list.slice(0, 5), { ...list[5], ...change }], end)
        .length,
      0,
    );
  }
  for (const j of list.slice(3)) j.stats.memory_bytes.peak = 1900;
  assert.equal(sizingReviews(list, end)[0].nearMemory, 3);
});

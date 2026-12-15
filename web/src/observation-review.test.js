import { test } from "node:test";
import assert from "node:assert/strict";
import {
  jobEvidence,
  fitReview,
  residency,
  archiveTrace,
} from "./observation-review.js";
import { model } from "./history-replay.js";
const base = Date.parse("2026-04-14T10:00:00Z");
const at = (n) => new Date(base + n * 1000).toISOString();
const size = {
  cpu_millis: 2000,
  memory_bytes: 4000,
  disk_bytes: 5000,
  runners: 1,
};
function run(i) {
  const event = (kind, n, extras = {}) => ({
    repository: "r",
    workflow: "w",
    run_id: String(i),
    attempt: 1,
    job_id: String(i),
    server: "h",
    profile: "heavy",
    profile_revision: "2",
    group: "build",
    request_id: "req" + i,
    logical_job: "unit",
    revision: "v1",
    matrix: "a",
    kind,
    confidence: "provider",
    occurred_at: at(200 * i + n),
    ...extras,
  });
  return [
    event("queued", -40),
    event("decision", -20, {
      decision: {
        policy_revision: "p",
        candidates: [
          { eligible: true, server: "h", profile: "heavy", capacity: size },
        ],
      },
    }),
    event("reserved", -10, { resources: size }),
    event("execution_started", 0),
    event("completed", 100, { result: "success" }),
    ...Array.from({ length: 11 }, (_, j) =>
      event("sample", j * 10, {
        sample: { cpu_millis: 100, memory_bytes: 200, disk_bytes: 300 },
      }),
    ),
  ];
}
test("late observations, ambiguous phases and inferred events never fabricate intervals", () => {
  const rows = run(1).reverse();
  const job = jobEvidence(rows)[0];
  assert.equal(job.wait, 40);
  assert.equal(job.duration, 100);
  const points = rows.filter((e) => e.sample);
  points.forEach((e, i) => (e.sample.cpu_seconds = i));
  assert.equal(jobEvidence(rows)[0].stats.cpu_seconds.delta, undefined);
  points.forEach((e, i) => (e.sample.cpu_seconds = 10 - i));
  assert.equal(jobEvidence(rows)[0].stats.cpu_seconds.delta, 10);
  assert.equal(job.startup, undefined);
  assert.equal(
    jobEvidence([...rows, { ...rows.at(-1), confidence: "inferred" }])[0].wait,
    40,
  );
  assert.equal(jobEvidence([...rows, rows.at(-1)])[0].wait, undefined);
  assert.equal(
    jobEvidence([...rows, { ...rows[0], attempt: 2 }])[0].duration,
    undefined,
  );
});
test("fit requires independent comparable jobs, complete counters and no outlier or change", () => {
  const jobs = jobEvidence(Array.from({ length: 6 }, (_, i) => run(i)).flat());
  const limits = [500, 500, 500];
  assert.match(fitReview(jobs, limits), /Held-out peaks fit/);
  assert.match(fitReview([...jobs, jobs[0]], limits), /independent/);
  jobs[0].stats.cpu_millis.peak = 180;
  assert.match(fitReview(jobs, limits), /changed/);
  jobs[1].adequate = false;
  assert.match(fitReview(jobs, limits), /complete/);
});
test("closed residency is priced once and overlap refuses attribution", () => {
  const events = run(1);
  const held = {
    kind: "held",
    server: "h",
    occurred_at: at(50),
    until: at(150),
    request_id: "req1",
  };
  const result = residency([...events, held], "h", 1, 1, "864", base + 400000);
  assert.equal(result.ledger.length, 2);
  assert.equal(result.residual, 86200);
  assert.ok(
    residency(
      [...events, { ...held, until: at(201) }],
      "h",
      1,
      1,
      "864",
      base + 400000,
    ).conflict,
  );
});
test("recorded eligibility, withdrawal, capacity growth and membership exclusion", () => {
  const { trace, machines } = archiveTrace(jobEvidence(run(1)), "build", "p");
  const opt = { cap: 1, groupCap: 2, machines, weighted: true };
  assert.equal(model(trace, machines[0], opt).completed, 1);
  assert.equal(
    model(trace, machines[0], { ...opt, withdrawn: [0] }).unserved,
    1,
  );
  assert.equal(
    model(trace, machines[0], { ...opt, withdrawn: [0], clone: true })
      .completed,
    1,
  );
  assert.equal(
    model([{ ...trace[0], routes: [] }], machines[0], opt).unserved,
    1,
  );
});
import { occupancyHours, cleanupEvidence } from "./observation-review.js";
test("held and prepared residency require closed originals and cleanup is scoped", () => {
  const held = {
    request_id: "req1",
    server: "h",
    repository: "r",
    pool: "p",
    kind: "held",
    occurred_at: at(210),
    until: at(240),
  };
  const [row] = occupancyHours([...run(1), held]);
  assert.equal(row.hours, 30 / 3600);
  assert.equal(row.usage[0], (2 * 30) / 3600);
  assert.equal(occupancyHours([held, held])[0].hours, undefined);
  const withdrawal = { ...held, kind: "withdrawn" },
    proof = {
      ...held,
      kind: "cleanup_verified",
      confidence: "provider",
      occurred_at: at(250),
    };
  for (const mismatch of [
    { server: "b" },
    { pool: "q" },
    { synthetic: true },
    { confidence: "inferred" },
    { occurred_at: at(110) },
  ])
    assert.equal(
      cleanupEvidence([withdrawal, { ...proof, ...mismatch }])[0].verified,
      undefined,
    );
  assert.equal(cleanupEvidence([withdrawal, proof])[0].verified, proof);
});
test("continuous queue sightings require explicit lower bound replay and cannot override contradictory arrivals", () => {
  const events = run(1);
  events[0].kind = "queue_observed";
  const jobs = jobEvidence(events);
  assert.equal(archiveTrace(jobs, "build", "p").trace.length, 0);
  const row = archiveTrace(jobs, "build", "p", true).trace[0];
  assert.equal(row.lowerBound, true);
  assert.equal(row.at, Date.parse(events[0].occurred_at));
  const reversed = { ...events[0], kind: "queued", occurred_at: at(235) };
  assert.equal(
    archiveTrace(jobEvidence([...events, reversed]), "build", "p", true).trace
      .length,
    0,
  );
});

import { anomalyReview, median } from "./anomalies.js";

test("fast success, slow success and resource outliers use independent prior evidence", () => {
  assert.equal(median([1, 3, 4, 9]), 3.5);
  const events = Array.from({ length: 6 }, (_, i) => run(i)).flat();
  const current = run(6);
  current.find((e) => e.kind === "completed").occurred_at = at(1250);
  const jobs = jobEvidence([...events, ...current]);
  const review = anomalyReview(jobs, Date.parse(at(1500)));
  assert.equal(review.get(jobs[0])[0].reason, "Fast");
  assert.equal(review.get(jobs[0])[0].center, 100);
  assert.equal(review.get(jobs[0])[0].count, 6);
  assert.equal(
    review.get(jobs[0]).some((s) => s.label === "CPU mCPU"),
    false,
  );
  jobs[0].duration = 160;
  const slow = anomalyReview(jobs, Date.parse(at(1500)));
  assert.equal(slow.get(jobs[0])[0].reason, "Slow");
  assert.equal(
    anomalyReview(jobs, Date.parse(at(1500)), 100).get(jobs[0])[0].flagged,
    false,
  );
  jobs[0].duration = 100;
  jobs[0].stats.cpu_millis.peak = 900;
  const peaks = anomalyReview(jobs, Date.parse(at(1500)));
  assert.equal(
    peaks.get(jobs[0]).find((s) => s.label === "CPU mCPU").reason,
    "High",
  );
  jobs[0].server = "other";
  const change = anomalyReview(jobs, Date.parse(at(1500))).get(jobs[0]);
  assert.equal(change.length, 1);
  assert.match(change[0].confidence, /placement changed/);
  jobs[0].revision = "v2";
  assert.equal(
    anomalyReview(jobs, Date.parse(at(1500))).get(jobs[0]).length,
    0,
  );
});

test("attempt rates count failures and retries separately from successful run baselines", () => {
  const jobs = jobEvidence(Array.from({ length: 30 }, (_, i) => run(i)).flat());
  for (const j of jobs.slice(0, 2)) {
    j.attempt = 2;
    j.result = "failure";
  }
  const review = anomalyReview(jobs, Date.parse(at(6000)));
  assert.deepEqual(
    review.get(jobs[0]).map((s) => [s.label, s.value, s.reason]),
    [
      ["Failure %", 40, "High"],
      ["Retry %", 40, "High"],
    ],
  );
  jobs.at(-1).rows[0].synthetic = true;
  assert.deepEqual(anomalyReview(jobs, Date.parse(at(6000))).get(jobs[0]), []);
});

test("workflow route suggestions use latest observed job labels and positive eligibility", async () => {
  const {workflowRoutes} = await import("./observation-review.js");
  const decision = {source:"stock-lane-planner",kind:"decision",confidence:"controller",repository:"1",workflow:"2",
    labels:["Linux","self-hosted"],job_id:"10",occurred_at:"2026-02-01T00:00:00Z",sequence:1,
    decision:{candidates:[{eligible:true,server:"server",pool:"pool",profile:"medium"},
      {eligible:false,server:"other",pool:"pool2",profile:"heavy"}]}};
  const blocked = {...decision, job_id:"11",decision:{candidates:[]},labels:["self-hosted","linux"]};
  const independent = {...decision,repository:"9"};
  const routes = workflowRoutes([blocked,decision,decision,independent,{...blocked,sequence:2,job_id:"10"}]);
  assert.equal(routes.length,2);
  assert.equal(routes[0].unrouted,2);
  assert.equal(routes[0].routes.length,0);
  assert.equal(routes[1].suggestion,"Review medium");
  assert.equal(routes[1].jobs,1);
  const partial = workflowRoutes([decision, {...decision,synthetic:true,labels:null,decision:{}}]);
  assert.equal(partial.length,2);
  assert.equal(partial[0].synthetic,true);
  assert.equal(partial[0].suggestion,"Check requested labels");
});

test("job disk I/O excludes resets and overlapping originals",()=>{
  const a=run(1);
  const samples=a.filter(e=>e.sample);
  samples.forEach((e,i)=>{e.sample.disk_read_bytes=i*20;e.sample.disk_write_bytes=i*30;});
  assert.equal(jobEvidence(a)[0].stats.disk_read_bytes.delta,200);
  samples[5].sample.disk_write_bytes=0;
  assert.equal(jobEvidence(a)[0].stats.disk_write_bytes.delta,undefined);
  const b=run(1).map(e=>({...e,job_id:"other",repository:"another"}));
  for(const j of jobEvidence([...a,...b])){
    assert.ok(j.conflicts.includes("overlapping ownership"));
    assert.deepEqual(j.stats,{});
  }
});

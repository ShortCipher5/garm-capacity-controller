import { grouped, time, percentile } from "./observation-review.js";

export function outcome(job) {
  if (job.conflicts.length) return "Unknown";
  const facts = job.rows.filter((e) => e.confidence !== "inferred");
  const results = new Set(
    facts
      .filter((e) => ["superseded", "unserved", "cancelled"].includes(e.kind))
      .map((e) => e.kind),
  );
  if (job.result) results.add(job.result);
  if (results.size > 1) return "Conflicting outcomes";
  if (results.size) return [...results][0];
  if (facts.some((e) => e.kind === "execution_started"))
    return "Started · end unknown";
  return facts.some((e) => ["queued", "queue_observed"].includes(e.kind))
    ? "Waiting observed · outcome unknown"
    : "Unknown";
}
const complete = (j) => !!j.duration && Number.isFinite(j.duration);
export function coverageReason(j, now) {
  if (j.conflicts.length) return "Conflicting identity";
  if (
    ![
      j.repository,
      j.workflow,
      j.logical_job,
      j.revision,
      j.matrix,
      j.run_id,
      j.attempt,
      j.server,
      j.profile,
      j.profile_revision,
      j.group,
    ].every(Boolean)
  )
    return "Incomplete historical identity";
  if (j.attempt !== 1) return "Retry";
  if (!complete(j) || outcome(j) !== "success")
    return "Incomplete or unsuccessful";
  if (!j.adequate || !j.resources) return "Insufficient measurements";
  if (now - (j.at + j.duration * 1000) > 30 * 86400000)
    return "Expired · older than 30 days";
  if (j.stats.disk_bytes?.peak >= j.resources.disk_bytes && j.resources.disk_bytes>0)
    return "Disk reservation exhausted";
  if (j.stats.throttled_nanos && j.stats.throttled_nanos.delta==null) return "Incomplete throttle counters";
  if (j.stats.throttled_nanos?.delta > 0)
    return "Guest CPU throttling observed";
  if (j.stats.memory_stall_bp?.peak > 0 || j.stats.oom_kills?.peak > 0)
    return "Memory pressure observed";
  return "Comparable";
}
// Runner seconds are split at the period boundary. A retry can never be
// counted as a new first attempt. Unknown attribution has its own residual.
export function periods(jobs, end, days) {
  const width = days * 86400000;
  if (
    !Number.isSafeInteger(days) ||
    days < 1 ||
    days > 365 ||
    !Number.isFinite(end)
  )
    return [];
  const totals = (list, start) => {
    const a = {
      first: 0,
      count: 0,
      retry: 0,
      unknown: 0,
      failed: 0,
      ids: [],
      policies: new Set(),
      profiles: new Set(),
      queue: 0,
      waits: 0,
    };
    for (const j of list) {
      if (!complete(j)) continue;
      const seconds =
        (Math.min(start + width, j.at + j.duration * 1000) -
          Math.max(start, j.at)) /
        1000;
      if (seconds <= 0) continue;
      a.ids.push(j.key);
      if (j.conflicts.length || ![j.workflow,j.logical_job,j.matrix,j.revision,j.run_id].every(Boolean)) a.unknown+=seconds;
      else if (j.attempt === 1) {
        a.first += seconds;
        a.count++;
      } else if (j.attempt > 1) a.retry += seconds;
      else a.unknown += seconds;
      if (j.result === "failure") a.failed += seconds;
      if (j.profile)
        a.profiles.add(j.profile + " / " + (j.profile_revision || "?"));
      if (j.wait != null && j.at >= start) {
        a.queue += j.wait;
        a.waits++;
      }
      for (const e of j.rows)
        if (e.decision && e.confidence !== "inferred")
          a.policies.add(e.decision.policy_revision);
    }
    return { ...a, total: a.first + a.retry + a.unknown };
  };
  return grouped(jobs, (j) =>
    JSON.stringify([
      j.repository,
      j.workflow,
      j.revision,
      j.logical_job,
      j.matrix,
      ...(j.rows[0]?.synthetic ? ["Synthetic"] : []),
    ]),
  )
    .map(([k, list]) => {
      const before = totals(list, end - 2 * width),
        after = totals(list, end - width);
      const volume =
        (after.count - before.count) *
        (before.count
          ? before.first / before.count
          : after.count
            ? after.first / after.count
            : 0);
      return {
        label: JSON.parse(k)
          .map((x) => x || "?")
          .join(" / "),
        before,
        after,
        volume,
        runtime: after.first - before.first - volume,
        retry: after.retry - before.retry,
        unknown: after.unknown - before.unknown,
        change: after.total - before.total,
      };
    })
    .filter((x) => x.before.total || x.after.total);
}
// Require same provider run and leg, same server, distinct attempts, exact
// size revisions, and one unambiguous pair. Rerun bias remains possible.
export function experiment(jobs, original, alternative, threshold) {
  const rows = [];
  for (const [, group] of grouped(
    jobs.filter(
      (j) =>
        [
          j.repository,
          j.workflow,
          j.revision,
          j.logical_job,
          j.matrix,
          j.run_id,
          j.server,
          j.group,
          j.profile,
          j.attempt,
          j.profile_revision,
        ].every(Boolean) && !j.conflicts.length,
    ),
    (j) =>
      JSON.stringify([
        j.repository,
        j.workflow,
        j.revision,
        j.logical_job,
        j.matrix,
        j.run_id,
        j.server,
        j.group,
        Boolean(j.rows[0]?.synthetic),
      ]),
  )) {
    const select = (k) =>
      group.filter(
        (j) => JSON.stringify([j.profile, j.profile_revision]) === k,
      );
    const a = select(original),
      b = select(alternative);
    if (
      a.length !== 1 ||
      b.length !== 1 ||
      a[0].attempt >= b[0].attempt ||
      a[0].at >= b[0].at ||
      (complete(a[0]) && a[0].at + a[0].duration * 1000 >= b[0].at)
    )
      continue;
    const x = a[0],
      y = b[0],
      measured =
        complete(x) &&
        complete(y) &&
        x.adequate &&
        y.adequate &&
        x.result === "success" &&
        y.result === "success";
    rows.push({
      before: x,
      after: y,
      change: measured ? 100 * (y.duration / x.duration - 1) : undefined,
      failed: y.result === "failure",
      wait: measured && x.wait != null && y.wait != null ? y.wait - x.wait : undefined,
    });
  }
  const changes = rows.map((r) => r.change).filter(Number.isFinite);
  return {
    rows,
    count: changes.length,
    median: percentile(changes, 0.5),
    rollback: rows.some((r) => r.failed || r.change > threshold),
  };
}
export function phaseReview(job) {
  const facts = job.rows.filter((e) => e.confidence !== "inferred");
  const phases = [
    ["Admission","queued","reserved"],
    ["Runner preparation","reserved","available"],
    ["Assignment to execution","assigned","execution_started"],
    ["Total to completion","queued","completed"],
    ["Guest startup", "started", "guest_ready"],
    [
      "DIR start to registration observations",
      "started_observed",
      "registration_observed",
    ],
    ["Completion to verified release", "completed", "released"],
    ["Registration", "guest_ready", "registered"],
    ["Availability", "registered", "available"],
    ["Awaiting job", "available", "assigned"],
    ["Execution", "execution_started", "completed"],
    ["Cleanup", "cleanup", "terminated"],
    ["Release", "terminated", "released"],
  ];
  const endpoint = (k) => {
    const rows = facts.filter((e) => e.kind === k);
    return rows.length === 1 && !job.conflicts.length ? rows[0] : null;
  };
  return phases.map(([label, from, to]) => {
    const a = endpoint(from),
      b = endpoint(to);
    if (!a || !b) return [label, null, "Missing or ambiguous endpoint"];
    if (time(b) < time(a)) return [label, null, "Clock or order conflict"];
    if (["guest_ready","started_observed"].includes(from) &&
        facts.some(e=>["prepared","preparing","prepared_hit"].includes(e.kind)))
      return [label,(time(b)-time(a))/1000,"Includes possible standby · excluded from latency comparisons"];
    return [
      label,
      (time(b) - time(a)) / 1000,
      a.source === b.source
        ? a.source
        : a.source+" → "+b.source+" · check synchronization",
    ];
  });
}
export function storage(series, asOf) {
  const measurements = series.filter(
    (e) =>
      e.kind === "sample" &&
      e.confidence !== "inferred" &&
      e.server &&
      e.sample,
  );
  return grouped(measurements, (e) =>
    JSON.stringify([
      e.synthetic?"Synthetic":"Observed",
      e.server,
      e.source,
      e.sample.storage_scope || "unspecified",
      e.pool,
      e.request_id,
      e.repository,
      e.job_id,
    ]),
  ).flatMap(([key, rows]) => {
    rows.sort((a, b) => time(a) - time(b));
    const last = rows.at(-1);
    return [
      "storage_available_bytes",
      "storage_available_inodes",
      "disk_bytes",
      "temp_bytes",
      "inodes",
      "cpu_busy_bp",
      "memory_available_bytes",
    ].flatMap((field) => {
      const observed = rows.filter((e) => Number.isFinite(e.sample[field]));
      if (!observed.length) return [];
      const sample = observed.at(-1),
        tail = observed.slice(-4),
        first = tail[0];
      const stale =
        asOf - time(sample) > 180000 || time(sample) > asOf || last !== sample;
      const free = field.includes("available");
      const total = field.replace("available", "total");
      const growth =
        (sample.sample[field] - first.sample[field]) * (free ? -1 : 1);
      const ok =
        tail.length >= 4 &&
        !stale &&
        !series.some(e=>e.kind==="outage" && e.synthetic===sample.synthetic && (!e.server||e.server===sample.server) && time(e)<=time(sample) && (!e.until||Date.parse(e.until)>time(first))) &&
        free &&
        tail.every(
          (e, i) =>
            Number.isFinite(e.sample[total]) &&
            e.sample[total] === sample.sample[total] &&
            (!i ||
              (time(e) > time(tail[i - 1]) &&
                time(e) - time(tail[i - 1]) <= 180000 &&
                tail[i - 1].sample[field] > e.sample[field])),
        );
      // Matching endpoints are required. Allocations may change mounts, so
      // keep the observed volume delta separate from the host-wide change.
      const linked = field==="storage_available_bytes" && sample.pool && sample.sample.storage_scope==="runner" && !stale && tail.length>1 ?
        grouped(measurements.filter(x=>x.server===sample.server && x.pool===sample.pool && x.synthetic===sample.synthetic &&
          x.job_id && x.request_id && x.runner_id && x.confidence==="provider" && Number.isFinite(x.sample.disk_bytes)),
          x=>JSON.stringify([x.repository,x.job_id,x.request_id,x.runner_id,x.source]))
          .flatMap(([,points])=>{
            const a=points.filter(x=>time(x)===time(first)), b=points.filter(x=>time(x)===time(sample));
            return a.length===1 && b.length===1 ? [a[0].repository+" #"+a[0].job_id+" · "+(b[0].sample.disk_bytes-a[0].sample.disk_bytes)+" B"]:[];
          }):[];
      return [
        {
          linked,
          scope: JSON.parse(key).filter(Boolean).join(" / "),
          backtest: free
            ? backtest(
                observed,
                field,
                series.filter(
                  (e) =>
                    e.kind === "outage" &&
                    e.confidence !== "inferred" &&
                    (!e.server || e.server === sample.server),
                ),
              )
            : null,
          field,
          count: observed.length,
          last: sample.sample[field],
          stale,
          growth: tail.length > 1 ? growth : null,
          seconds: ok
            ? (sample.sample[field] * (time(sample) - time(first))) /
              1000 /
              growth
            : null,
        },
      ];
    });
  });
}

// Compare equal UTC windows. The last interval is used once for scoring.
// A positive change means consumption. Discontinuities suppress a forecast.
export function backtest(samples, field, outages = []) {
  const week = 7 * 86400000,
    span = 180000;
  const series = samples
    .filter(
      (e) => e.confidence !== "inferred" && Number.isFinite(e.sample?.[field]),
    )
    .sort((a, b) => time(a) - time(b));
  if (!series.length) return null;
  const last = time(series.at(-1)),
    total = field.replace("available", "total");
  const intervals = [3, 2, 1, 0].map((n) => {
    const end = last - week * n;
    const points = series
      .filter((e) => time(e) > end - span * 4 && time(e) <= end)
      .slice(-4);
    if (
      points.length !== 4 ||
      time(points.at(-1)) !== end ||
      (n>0 && points.some(p=>Date.parse(p.observed_at)>last-span*4)) ||
      points.some(
        (e) =>
          !Number.isFinite(e.sample[total]) ||
          e.sample[total] !== series.at(-1).sample[total],
      )
    )
      return null;
    if (
      outages.some(
        (e) =>
          time(e) <= end && (!e.until || Date.parse(e.until) > time(points[0])),
      )
    )
      return null;
    if (
      points
        .slice(1)
        .some(
          (p, i) =>
            time(p) <= time(points[i]) ||
            time(p) - time(points[i]) > span ||
            p.sample[field] > points[i].sample[field],
        )
    )
      return null;
    return (
      ((points[0].sample[field] - points[3].sample[field]) * 1000) /
      (end - time(points[0]))
    );
  });
  if (intervals.includes(null)) return null;
  const prior = intervals.slice(0, 3),
    observed = intervals[3],
    recent = prior[2],
    seasonal = percentile(prior, 0.5);
  return {
    recent,
    seasonal,
    observed,
    recentError: Math.abs(recent - observed),
    seasonalError: Math.abs(seasonal - observed),
    low: Math.min(...prior),
    high: Math.max(...prior),
  };
}

// Each column has its own denominator. Missing samples cannot contribute zero.
export function pressureRanking(jobs, by, metric) {
  const keys =
    by === "workflow"
      ? ["repository", "workflow", "revision", "logical_job", "matrix"]
      : [by];
  return grouped(jobs, (j) =>
    JSON.stringify([
      ...keys.map((k) => j[k] || null),
      ...(j.rows[0]?.synthetic ? ["Synthetic"] : []),
    ]),
  )
    .map(([key, all]) => {
      const valid = all.filter((j) => !j.conflicts.length);
      const timed = valid.filter((j) => Number.isFinite(j.duration));
      const waits = valid
        .filter((j) => Number.isFinite(j.wait))
        .sort((a, b) => a.wait - b.wait);
      const memory = valid
        .filter((j) => Number.isFinite(j.stats.memory_bytes?.peak))
        .sort((a, b) => b.stats.memory_bytes.peak - a.stats.memory_bytes.peak);
      const long = timed.sort((a, b) => b.duration - a.duration)[0];
      return {
        name: JSON.parse(key)
          .map((v) => v ?? "Unknown")
          .join(" · "),
        count: all.length,
        hours: timed.length
          ? timed.reduce((s, j) => s + j.duration, 0) / 3600
          : null,
        wait: percentile(waits.map((j) => j.wait)),
        peak: memory[0]?.stats.memory_bytes.peak,
        counts: [timed.length, waits.length, memory.length],
        original:
          metric === "hours"
            ? long
            : metric === "wait"
              ? waits[Math.ceil(waits.length * 0.95) - 1]
              : memory[0],
      };
    })
    .sort(
      (a, b) =>
        (b[metric] ?? -1) - (a[metric] ?? -1) || a.name.localeCompare(b.name),
    );
}

// Rank the measured differences without adding overlapping lifecycle phases.
// Guest throttle counters are cumulative and never represent host CPU usage.
export function explainPerformance(job, scores) {
  const flags = scores.filter((s) => s.flagged);
  const execution = flags.find((s) => s.label.startsWith("Execution s"));
  const notices = [];
  if (execution) {
    const delta =
      execution.center > 0
        ? Math.round((100 * execution.delta) / execution.center)
        : null;
    notices.push(
      `Execution took ${+execution.value.toFixed(2)} s versus a median of ${+execution.center.toFixed(2)} s across ${execution.count} prior runs${delta === null ? "" : " (" + (delta > 0 ? "+" : "") + delta + "%)"}. ${execution.confidence} confidence.`,
    );
    if (execution.label !== "Execution s")
      notices.push(
        "Placement changed. Compare host and profile revisions before attributing the change to workflow code.",
      );
    if (execution.delta < 0)
      notices.push(
        "This run succeeded unusually quickly. Verify expected steps, artifacts and cache hits before treating the difference as an improvement.",
      );
    else if (
      !flags.some((s) =>
        ["CPU mCPU", "Memory MiB", "Guest throttle s"].includes(s.label),
      )
    )
      notices.push(
        "Review build and test step timings. Missing CPU or pressure samples cannot exclude a host constraint.",
      );
  }
  const high = (label) => flags.some((s) => s.label === label && s.delta > 0);
  if (high("Queue s"))
    notices.push(
      "The wait before execution increased. Review competing work and eligible placements. Provisioning may overlap this wait.",
    );
  if (high("Provisioning s"))
    notices.push(
      "Runner startup took longer. Compare creation and guest readiness events.",
    );
  if (high("Registration s"))
    notices.push(
      "Registration after guest readiness took longer. Review the runner connection and registration evidence.",
    );
  if (high("DIR start to registration s"))
    notices.push(
      "More time elapsed between observed start and registration on DIR. This interval includes guest startup and observation delay.",
    );
  if (high("Completion to release s"))
    notices.push(
      "Capacity remained charged longer after completion. Check retirement and release receipts for this original.",
    );
  if (high("Cleanup s"))
    notices.push(
      "Cleanup after execution increased. Inspect retirement and release before assuming capacity is free.",
    );
  if (high("Guest throttle s"))
    notices.push(
      "Guest CPU throttling increased during execution. Compare this job’s allowance with shared server pressure. A longer run also gives the counter more time to increase.",
    );
  if (high("Memory MiB") || high("CPU mCPU"))
    notices.push(
      "Higher resource peaks coincided with this run. Check the job measurements against the reserved profile.",
    );
  if (high("Disk MiB") || high("Temporary MiB"))
    notices.push(
      "Storage use increased. Compare artifact and scratch sizes for this leg.",
    );
  if (high("Failure %") || high("Retry %"))
    notices.push(
      "Review failures and retried attempts separately before changing runner sizes.",
    );
  if (job.stats.oom_kills?.peak > 0 || job.stats.memory_stall_bp?.peak > 0)
    notices.push(
      "Memory pressure was observed. Inspect the guest memory limit before testing a smaller profile.",
    );
  return notices;
}

// Compare only like-for-like executions within a loaded period. The most
// recent independent completion tests the direction seen in training.
export function sizingReviews(jobs, asOf) {
  const dimensions = [
    "repository",
    "workflow",
    "revision",
    "logical_job",
    "matrix",
    "server",
    "group",
    "profile",
    "profile_revision",
  ];
  const groupedRuns = grouped(
    jobs.filter(
      (j) =>
        j.at >= asOf - 30 * 86400000 &&
        j.at <= asOf &&
        dimensions.every((k) => j[k]),
    ),
    (j) =>
      JSON.stringify([
        Boolean(j.rows[0]?.synthetic),
        ...dimensions.map((k) => j[k]),
      ]),
  );
  const result = [];
  for (const [, list] of groupedRuns) {
    if (
      list.length < 6 ||
      new Set(list.map((j) => j.run_id)).size !== list.length
    )
      continue;
    const ordered = list.slice().sort((a, b) => a.at - b.at);
    const latest = ordered.at(-1);
    if (
      !ordered.every(
        (j, i) =>
          j.run_id &&
          !j.conflicts.length &&
          j.attempt === 1 &&
          j.adequate &&
          outcome(j) === "success" &&
          j.duration > 0 &&
          j.at + j.duration * 1000 <=
            (i + 1 === list.length ? asOf : ordered[i + 1].at),
      )
    )
      continue;
    const fields = ["cpu_millis", "memory_bytes", "disk_bytes"];
    if (
      !fields.every(
        (field) =>
          latest.resources?.[field] > 0 &&
          ordered.every(
            (j) =>
              j.resources?.[field] === latest.resources[field] &&
              Number.isFinite(j.stats[field]?.peak),
          ),
      )
    )
      continue;
    const ratios = fields.map((field) =>
      ordered.map((j) => j.stats[field].peak / j.resources[field]),
    );
    const memory = ratios[1];
    const throttle = (j) => j.stats.throttled_nanos?.delta > 0;
    const nearMemory = memory.filter((x) => x >= 0.9).length;
    const throttled = ordered.filter(throttle).length;
    const row = {
      latest,
      count: ordered.length,
      nearMemory,
      throttled,
      peaks: ratios.map((xs) => Math.max(...xs)),
    };
    if (nearMemory >= 3 && memory.at(-1) >= 0.9) {
      result.push({
        ...row,
        reason: "Review RAM headroom · at least 90% in " + nearMemory + " jobs",
      });
    } else if (throttled >= 3 && throttle(latest)) {
      result.push({
        ...row,
        reason: "Check CPU limits · guest throttling in " + throttled + " jobs",
      });
    } else if (
      ordered.every((j) => coverageReason(j, asOf) === "Comparable") &&
      ratios.every(
        (xs) => xs.at(-1) <= 1.5 * percentile(xs.slice(0, -1), 0.5),
      ) &&
      row.peaks.every((v) => v <= 0.5)
    ) {
      result.push({
        ...row,
        reason:
          "Preview a smaller profile · every sampled peak fits half the current reservation",
      });
    }
  }
  return result.sort((a, b) => b.latest.at - a.latest.at);
}

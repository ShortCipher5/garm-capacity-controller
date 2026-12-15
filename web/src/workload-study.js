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
      a.ids.push(j.job);
      if (j.attempt === 1) {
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
      a[0].at >= b[0].at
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
      wait: x.wait != null && y.wait != null ? y.wait - x.wait : undefined,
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
    ["Guest startup", "started", "guest_ready"],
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
    return [
      label,
      (time(b) - time(a)) / 1000,
      a.source === b.source
        ? "Same source"
        : "Different clocks · check synchronization",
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
      e.server,
      e.source,
      e.sample.storage_scope || e.pool || "unspecified",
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
      return [
        {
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
  return grouped(jobs, (j) => JSON.stringify(keys.map((k) => j[k] || null)))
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

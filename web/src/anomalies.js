import { grouped, percentile, time } from "./observation-review.js";
import { outcome } from "./workload-study.js";

export function median(values) {
  const v = values.filter(Number.isFinite).sort((a, b) => a - b);
  const n = v.length;
  return n
    ? (v[Math.floor((n - 1) / 2)] + v[Math.floor(n / 2)]) / 2
    : undefined;
}

const end = (j) => j.at + j.duration * 1000;
const identity = [
  "repository",
  "workflow",
  "revision",
  "logical_job",
  "matrix",
  "group",
];
const placement = (j) => [j.server, j.profile, j.profile_revision];
const first = (j) => j.attempt === 1 && j.result === "success";
const metrics = [
  ["duration", "Execution s", 5],
  ["wait", "Queue s", 5],
  ["startup", "Provisioning s", 5],
  ["registration", "Registration s", 5],
  ["cleanup", "Cleanup s", 5],
  ["dir_registration", "DIR start to registration s", 5],
  ["release", "Completion to release s", 5],
  ["throttled_nanos", "Guest throttle s", 1],
  ["cpu_millis", "CPU mCPU", 100],
  ["memory_bytes", "Memory MiB", 64],
  ["disk_bytes", "Disk MiB", 64],
  ["temp_bytes", "Temporary MiB", 64],
];

function endpoint(j, kind) {
  const rows = j.rows.filter(
    (e) => e.kind === kind && e.confidence !== "inferred",
  );
  return rows.length === 1 ? time(rows[0]) : undefined;
}

function measured(j, field, asOf) {
  if (["registration","dir_registration","startup"].includes(field) &&
      j.rows.some(e=>e.confidence!=="inferred" && ["prepared","preparing","prepared_hit"].includes(e.kind))) return;
  if (field === "release") {
    const at = endpoint(j, "released");
    if (at >= end(j) && at <= asOf) return (at - end(j)) / 1000;
    return;
  }
  if (field === "dir_registration") {
    const a = endpoint(j, "started_observed"),
      b = endpoint(j, "registration_observed");
    if (b >= a && b <= j.at) return (b - a) / 1000;
    return;
  }
  if (field === "registration") {
    const start = endpoint(j, "guest_ready"),
      registered = endpoint(j, "registered");
    if (registered >= start && registered <= j.at)
      return (registered - start) / 1000;
    return;
  }
  if (field === "startup")
    return endpoint(j, "available") <= j.at ? j.startup : undefined;
  if (field === "cleanup")
    return endpoint(j, "cleanup") >= end(j) && endpoint(j, "terminated") <= asOf
      ? j.cleanup
      : undefined;
  if (field in j) return j[field];
  const rows = j.rows.filter(
    (e) =>
      e.confidence !== "inferred" &&
      Number.isFinite(e.sample?.[field]) &&
      time(e) >= j.at &&
      time(e) <= end(j),
  );
  const points = rows.map(time);
  if (
    new Set(rows.map((e) => e.source)).size !== 1 ||
    new Set(points).size !== points.length
  )
    return;
  const bounds = [j.at, ...points, end(j)];
  if (
    new Set(points).size < 10 ||
    bounds.slice(1).some((at, i) => at - bounds[i] > j.duration * 100)
  )
    return;
  if (field === "throttled_nanos") {
    const delta = j.stats[field]?.delta;
    if (
      !Number.isSafeInteger(delta) ||
      delta < 0 ||
      rows.some(
        (e) =>
          !Number.isSafeInteger(e.sample[field]) ||
          e.confidence !== "provider" ||
          !e.server ||
          !e.runner_id ||
          !e.request_id ||
          !e.run_id ||
          !e.attempt,
      )
    )
      return;
    return delta / 1e9;
  }
  return j.stats[field]?.peak / (field === "cpu_millis" ? 1 : 1048576);
}

function comparison(label, value, history, floor, percent, originals) {
  if (!Number.isFinite(value) || history.length < 5) return;
  const center = median(history);
  const mad = median(history.map((v) => Math.abs(v - center)));
  const limit = Math.max(floor, (center * percent) / 100, 4.4478 * mad);
  const delta = value - center;
  const flagged = Math.abs(delta) > limit;
  const direction =
    label === "Execution s"
      ? delta < 0
        ? "Fast"
        : "Slow"
      : delta < 0
        ? "Low"
        : "High";
  return {
    label,
    value,
    center,
    mad,
    limit,
    delta,
    flagged,
    p95: percentile(history),
    originals,
    count: history.length,
    confidence:
      history.length >= 20
        ? "High"
        : history.length >= 10
          ? "Moderate"
          : "Limited",
    reason: flagged ? direction : "In range",
  };
}

// Score the selected run only against earlier completions. A placement change
// has its own comparison and never populates the same-placement baseline.
export function anomalyReview(jobs, asOf, percent = 30) {
  const result = new Map();
  if (!Number.isFinite(percent) || percent < 10 || percent > 200) return result;
  const valid = jobs.filter(
    (j) =>
      !j.conflicts.length &&
      [
        ...identity.map((k) => j[k]),
        ...placement(j),
        j.run_id,
        j.attempt,
      ].every(Boolean) &&
      j.duration > 0 &&
      j.at >= asOf - 30 * 86400000 &&
      end(j) <= asOf &&
      ["success", "failure"].includes(outcome(j)),
  );
  const values = new Map(
    valid.map((j) => [j, metrics.map(([field]) => measured(j, field, asOf))]),
  );
  const key = (j) => [j.rows[0].synthetic, ...identity.map((k) => j[k])];
  for (const [, group] of grouped(valid, (j) => JSON.stringify(key(j)))) {
    group.sort((a, b) => end(b) - end(a));
    const previous = new Map();
    for (const j of [...group].reverse()) {
      const id = JSON.stringify(placement(j));
      const list = previous.get(id) || [];
      const scores = [];
      if (first(j)) {
        for (const [index, [field, label, floor]] of metrics.entries()) {
          const v = values.get(j)[index];
          if (!Number.isFinite(v)) continue;
          const seen = new Set([j.run_id]),
            originals = [];
          for (let i = list.length - 1; i >= 0 && originals.length < 30; i--) {
            const r = list[i];
            if (
              !first(r) ||
              end(r) >= j.at ||
              (field === "cleanup" && !(endpoint(r, "terminated") < j.at)) ||
              (field === "release" && !(endpoint(r, "released") < j.at)) ||
              seen.has(r.run_id) ||
              !Number.isFinite(values.get(r)[index])
            )
              continue;
            seen.add(r.run_id);
            originals.push(r);
          }
          const score = comparison(
            label,
            v,
            originals.map((r) => values.get(r)[index]),
            floor,
            percent,
            originals,
          );
          if (score) scores.push(score);
        }
      }
      if (list.length >= 29 && end(list.at(-1)) < end(j)) {
        const runs = [j, ...list.slice(-29).reverse()];
        for (const { label, match } of [
          { label: "Failure %", match: (r) => r.result === "failure" },
          { label: "Retry %", match: (r) => r.attempt > 1 },
        ]) {
          const rates = Array.from(
            { length: 6 },
            (_, i) =>
              runs.slice(i * 5, i * 5 + 5).filter((r) => match(r)).length * 20,
          );
          scores.push(
            comparison(
              label,
              rates[0],
              rates.slice(1),
              20,
              percent,
              runs.slice(1),
            ),
          );
        }
      }
      result.set(j, scores);
      list.push(j);
      previous.set(id, list);
    }
    const successes = group.filter(first);
    for (const [i, j] of successes.entries()) {
      if (result.get(j).some((s) => s.label === "Execution s")) continue;
      let index = i + 1;
      const seen = new Set([j.run_id]);
      while (
        index < successes.length &&
        JSON.stringify(placement(successes[index])) ===
          JSON.stringify(placement(j))
      ) {
        seen.add(successes[index++].run_id);
      }
      const prior = successes[index];
      if (!prior || end(prior) >= j.at) continue;
      const block = [];
      for (let n = index; n < successes.length && block.length < 30; n++) {
        const r = successes[n];
        if (JSON.stringify(placement(r)) !== JSON.stringify(placement(prior)))
          break;
        if (end(r) < j.at && !seen.has(r.run_id)) block.push(r);
        seen.add(r.run_id);
      }
      const score = comparison(
        "Execution s",
        j.duration,
        block.map((r) => r.duration),
        5,
        percent,
        block,
      );
      if (score) {
        score.label =
          "Execution s after " +
          placement(prior).join(" / ") +
          " → " +
          placement(j).join(" / ");
        score.confidence = "Limited · placement changed";
        result.get(j).push(score);
      }
    }
  }
  return result;
}

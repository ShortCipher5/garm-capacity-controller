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
  ["cpu_millis", "CPU mCPU", 100],
  ["memory_bytes", "Memory MiB", 64],
  ["disk_bytes", "Disk MiB", 64],
  ["temp_bytes", "Temporary MiB", 64],
];

function measured(j, field) {
  if (field in j) return j[field];
  const points = j.rows
    .filter(
      (e) => e.confidence !== "inferred" && Number.isFinite(e.sample?.[field]),
    )
    .map(time)
    .filter((at) => at >= j.at && at <= end(j));
  const bounds = [j.at, ...points, end(j)];
  if (
    new Set(points).size < 10 ||
    bounds.slice(1).some((at, i) => at - bounds[i] > j.duration * 100)
  )
    return;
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
    valid.map((j) => [j, metrics.map(([field]) => measured(j, field))]),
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
        for (const [index, [, label, floor]] of metrics.entries()) {
          const v = values.get(j)[index];
          if (!Number.isFinite(v)) continue;
          const seen = new Set([j.run_id]),
            originals = [];
          for (let i = list.length - 1; i >= 0 && originals.length < 30; i--) {
            const r = list[i];
            if (
              !first(r) ||
              end(r) >= j.at ||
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
        if (!seen.has(r.run_id)) block.push(r);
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

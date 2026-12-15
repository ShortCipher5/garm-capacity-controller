import { ciUsageDiskView } from "./ci-health-usage.js";
import { assignmentStats } from "./ci-health-assignment-trends.js";
export const phases = {
  Queue: (j) =>
    j.queue?.basis === "observed_endpoints" ? j.queue.nanoseconds : null,
  "Placement → create authorization": (j) => j.placement_to_create_ns,
  "Create → start authorization": (j) => j.create_to_start_claim_ns,
  "Bootstrap claim → retained receipt": (j) => j.bootstrap_claim_to_receipt_ns,
  "Start authorization → assignment recorded": (j) =>
    j.start_to_assignment_record_ns,
  "Completion recorded → release": (j) => j.completion_record_to_release_ns,
  "Machine boot": () => null,
  "Runner registration": () => null,
  Execution: (j) => j.execution_ns,
  "Stop → release": (j) => j.stop_to_release_ns,
  "Placement → release": (j) => j.placement_to_release_ns,
};
export const stats = (values) =>
  assignmentStats(values.filter((v) => v != null).map((v) => BigInt(v)));
export function groupBy(rows, key) {
  const result = new Map();
  for (const row of rows) {
    const k = key(row);
    if (!result.has(k)) result.set(k, []);
    result.get(k).push(row);
  }
  return [...result].sort(([a], [b]) => a.localeCompare(b));
}
export const identity = (j) =>
  [
    j.source,
    j.repository_id,
    j.workflow_id,
    j.run_id,
    j.attempt,
    j.job_id,
  ].join("/");
export function measured(j) {
  const m = j.measured;
  if (!m) return [];
  return [
    Number(m.cpu?.covered_ns) >= Number(m.window_ns) * 0.9
      ? Number(m.cpu?.peak_interval_millicpu)
      : NaN,
    Number(m.ram?.sample_peak_bytes) / 1048576,
    Number(ciUsageDiskView(m.disk).used?.peak) / 1048576,
  ];
}
export function backtest(rows, target) {
  const ordered = rows
    .slice()
    .sort((a, b) => Date.parse(a.started_at) - Date.parse(b.started_at));
  if (new Set(rows.map((j) => j.run_id)).size !== rows.length)
    return "Ambiguous legs within a run";
  if (
    rows.length < 6 ||
    target.length !== 3 ||
    !target.every((n) => Number.isSafeInteger(n) && n > 0)
  )
    return "Need six complete samples and three positive limits";
  if (
    ordered.some(
      (j) =>
        !(Date.parse(j.completed_at) > Date.parse(j.started_at)) ||
        j.assignment_conflict ||
        !j.started_at ||
        !j.completed_at ||
        j.conclusion !== "success" ||
        !j.execution_ns ||
        measured(j).length !== 3 ||
        !measured(j).every(Number.isFinite),
    )
  )
    return "Incomplete coverage or unsuccessful job";
  const hold = ordered.pop();
  if (
    ordered.some(
      (j) => Date.parse(j.completed_at) >= Date.parse(hold.started_at),
    )
  )
    return "Need an independent later run";
  const fits = (j) => measured(j).every((n, i) => n * 1.2 <= target[i]);
  if (!ordered.every(fits)) return "Training peaks exceed proposed headroom";
  return fits(hold)
    ? "Held-out peaks fit · review manually"
    : "Held-out miss · retain profile";
}
export function calendar(rows, local) {
  return groupBy(rows, (j) => {
    if (!j.started_at) return "Unknown start";
    const d = new Date(j.started_at);
    return (
      ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][
        local ? d.getDay() : d.getUTCDay()
      ] +
      " " +
      String(local ? d.getHours() : d.getUTCHours()).padStart(2, "0") +
      ":00"
    );
  }).map(([key, list]) => ({
    key,
    count: list.length,
    servers: [...new Set(list.map((j) => j.server || "—"))],
    wait: stats(list.map(phases.Queue)),
    create: stats(list.map(phases["Create → start authorization"])),
    execution: stats(list.map((j) => j.execution_ns)),
  }));
}

// Compare overlapping units only. Use the sum of observed intervals for
// CPU, and the highest per-run ratio for gauges. Never add sampled peaks.
export function coverageByRepository(rows) {
  return groupBy(rows, (j) => j.source + "/" + j.repository_id).map(
    ([key, jobs]) => {
      let cpu = 0n,
        budget = 0n,
        observed = 0n,
        possible = 0n,
        count = 0;
      const gauge = [[], []];
      for (const j of jobs) {
        if (j.assignment_conflict || !j.execution_ns) continue;
        possible += BigInt(j.execution_ns);
        const c = j.measured?.cpu;
        if (
          c?.covered_ns &&
          c.average_millicpu != null &&
          Number(j.allocated_millicpu) > 0 &&
          BigInt(c.covered_ns) <= BigInt(j.execution_ns)
        ) {
          cpu += BigInt(c.average_millicpu) * BigInt(c.covered_ns);
          budget += BigInt(j.allocated_millicpu) * BigInt(c.covered_ns);
          observed += BigInt(c.covered_ns);
          count++;
        }
        const m = measured(j);
        [j.allocated_ram_mib, j.allocated_disk_mib].forEach((n, i) => {
          if (Number(n) > 0 && Number.isFinite(m[i + 1]))
            gauge[i].push((100 * m[i + 1]) / Number(n));
        });
      }
      const percent = (num, den) =>
        den ? Number((1000n * num) / den) / 10 + "%" : "—";
      return [
        key,
        jobs.length,
        count,
        percent(observed, possible),
        percent(cpu, budget),
        ...gauge.map((g) =>
          g.length ? Math.max(...g).toFixed(1) + "% (" + g.length + ")" : "—",
        ),
      ];
    },
  );
}

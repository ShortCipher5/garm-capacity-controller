import {ciUsageDiskView} from "./ci-health-usage.js";

export const assignmentMetrics = {
  execution: "Execution time",
  cpu: "CPU interval peak",
  memory: "Memory sampled peak",
  used: "Disk used sampled peak",
  read: "Disk bytes read",
  write: "Disk bytes written",
};

function measurement(job, metric) {
  if (metric === "execution") return job.execution.nanoseconds;
  const m = job.measured_runner_allocation;
  if (!m) return;
  const adequate = covered => covered && BigInt(covered) * 10n >= BigInt(m.window_ns) * 9n;
  if (metric === "cpu") return adequate(m.cpu?.covered_ns) ? m.cpu.peak_interval_millicpu : undefined;
  if (metric === "memory") return m.ram?.sample_peak_bytes;
  const disk = ciUsageDiskView(m.disk);
  if (metric === "used") return disk.used?.peak;
  const io = disk[metric];
  return adequate(io?.covered) ? io.bytes : undefined;
}

export function assignmentStats(samples) {
  const values = samples.slice().sort((a,b) => a < b ? -1 : a > b ? 1 : 0);
  const count = values.length;
  return {count, mean:count ? values.reduce((a,b) => a+b,0n) / BigInt(count) : undefined,
    p50:values[Math.ceil(count * 0.5)-1], p95:values[Math.ceil(count * 0.95)-1]};
}

// Input timestamps have passed the UTC wire validator. Preserve sub-millisecond
// precision even at a window boundary.
export function nanos(iso) {
  const [seconds, fraction = ""] = iso.slice(0, -1).split(".");
  return BigInt(Date.parse(seconds + "Z")) * 1_000_000n + BigInt(fraction.padEnd(9, "0"));
}

export function weeklyAssignments(rows, asOf, metric) {
  const end = nanos(asOf);
  const week = 7n * 86400n * 1_000_000_000n;
  const groups = new Map();
  const period = label => ({label, completed:0, outcomes:new Map(), samples:[]});
  for (const j of rows) {
    if (!j.profile || !j.revision || !j.completed_at) continue;
    const age = end - nanos(j.observed_at);
    if (age < 0n || age >= 2n * week) continue;
    const retry = j.attempt === "1" ? "Initial" : "Retry";
    const key = JSON.stringify([j.source, j.repository_id, j.workflow_id, j.server, j.profile, j.revision, retry]);
    if (!groups.has(key)) groups.set(key, {key, job:j, retry, periods:[period("Last 7 days"), period("Previous 7 days")]});
    const p = groups.get(key).periods[age < week ? 0 : 1];
    p.completed++;
    p.outcomes.set(j.conclusion, (p.outcomes.get(j.conclusion) ?? 0) + 1);
    const value = measurement(j, metric);
    if (value !== undefined) p.samples.push(BigInt(value));
  }
  return [...groups.values()].map(g => ({...g, periods:g.periods.map(p => ({...p, ...assignmentStats(p.samples)}))}));
}

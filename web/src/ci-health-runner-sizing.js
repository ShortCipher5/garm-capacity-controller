// A single execution supports an operator review of its own measured pressure.
// It cannot establish a comparable workload cohort or an amount to resize by.
export function reviewRecordedRunnerSizing(job) {
  const measured = job.measured_runner_allocation;
  if (!job.profile || !job.revision || !measured || !job.completed_at) return [];
  const window = BigInt(measured.window_ns);
  if (window < 60_000_000_000n || measured.samples < 4) return [];
  const dimensions = [
    ["CPU", measured.cpu, "average_millicpu", BigInt(job.allocated_millicpu)],
    ["memory", measured.ram, "mean_bytes", BigInt(job.allocated_ram_mib) * 1048576n],
  ];
  const results = [];
  for (const [label, metric, mean, limit] of dimensions) {
    if (limit <= 0n || metric?.[mean] === undefined || !metric.covered_ns) continue;
    const covered = BigInt(metric.covered_ns);
    const average = BigInt(metric[mean]);
    if (covered * 10n < window * 9n || average * 10n < limit * 9n) continue;
    results.push({dimension:label, percent: String(average * 100n / limit), coverage:String(covered * 100n / window)});
  }
  return results;
}

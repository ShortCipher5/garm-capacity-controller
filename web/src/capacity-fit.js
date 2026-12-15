// Snapshot guidance only. Never infer registration from repository names,
// or successful provisioning from the absence of a placement hold.
const dimensions = ["runners", "cpu_millis", "ram_mib", "disk_mib"];
export function capacityFit(budget, charged, size) {
  const counts = [];
  for (const k of dimensions) {
    const cap = budget?.[k],
      used = charged?.[k],
      unit = k === "runners" ? 1 : size?.[k];
    if (
      ![cap, used, unit].every((n) => Number.isSafeInteger(n) && n >= 0) ||
      !unit
    )
      return null;
    if (k === "disk_mib" && cap === 0) continue;
    counts.push(Math.max(0, Math.floor((cap - used) / unit)));
  }
  return Math.min(...counts);
}

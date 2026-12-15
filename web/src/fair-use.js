/** @type {Array<[string,string,number]>} */
export const controls = [
  ["heavy_cpu_millis", "Heavy at or above · millicores", 4096000],
  ["heavy_max", "Heavy runner ceiling · all routes", 1000000],
  ["recovery_bp", "Recover below % of allowance", 99.99],
  ["quota_millis", "Effective quota · millicores", 4096000],
  ["instant_bp", "Instant ceiling %", 100],
  ["preferred_bp", "Preferred CPU %", 100],
  ["burst_seconds", "Continuous burst · seconds", 3600],
  ["warning_bp", "Warn at % of allowance", 99.99],
  ["reserve_bp", "Keep unused % of allowance", 99.99],
  ["stabilize_seconds", "Rolling recovery hold · seconds", 3600],
  ["minimum_memory_mib", "Available RAM floor · MiB", 2 ** 40],
  ["minimum_root_mib", "Free root space · MiB", 2 ** 40],
  ["minimum_root_inodes", "Free root inode floor", 2 ** 52],
];
export function readFairUse(form) {
  if (form.get("disableFair") === "on") return null;
  const windows = [],
    seen = new Set();
  for (const segment of String(form.get("windowRules") || "").split(",")) {
    const m = segment.trim().match(/^(\d+)\s*=\s*(\d+(?:\.\d{1,2})?)$/);
    const minutes = Number(m?.[1]),
      limit_bp = Math.round(Number(m?.[2]) * 100);
    if (
      !m ||
      minutes < 5 ||
      minutes > 1440 ||
      seen.has(minutes) ||
      limit_bp < 1 ||
      limit_bp > 10000 ||
      windows.length >= 8
    )
      throw Error(
        "Enter up to eight distinct windows as minutes=percent, for example 15=80, 180=50.",
      );
    windows.push({ minutes, limit_bp });
    seen.add(minutes);
  }
  const value = { windows };
  const mode = form.get("cpuMode"),
    accounting = form.get("cpuAccounting");
  if (mode) value.mode = mode;
  if (form.get("preferDedicated") === "on") value.prefer_dedicated = true;
  if (accounting) value.accounting = accounting;
  for (const [key, label, max] of controls) {
    const n = Number(form.get(key) ?? 0),
      bp = key.endsWith("_bp");
    if (
      !Number.isFinite(n) ||
      n < 0 ||
      n > max ||
      (!bp && !Number.isInteger(n)) ||
      (bp && Math.round(n * 100) / 100 !== n)
    )
      throw Error("Check " + label);
    if (n) value[key] = bp ? Math.round(n * 100) : n;
  }
  if (
    (value.burst_seconds && !value.preferred_bp) ||
    value.preferred_bp > (value.instant_bp || 10000)
  )
    throw Error(
      "A burst needs a preferred CPU target at or below the instant ceiling.",
    );
  if (Boolean(value.heavy_max) !== Boolean(value.heavy_cpu_millis))
    throw Error("Enter both the heavy threshold and the server-wide maximum.");
  if (
    value.recovery_bp &&
    (!value.stabilize_seconds ||
      value.recovery_bp >= 10000 - (value.reserve_bp || 0))
  )
    throw Error(
      "Recovery requires a stabilization period and a threshold below the admission point.",
    );
  return value;
}

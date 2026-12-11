export const metricInteger = (v) => Number.isSafeInteger(v) && v >= 0;
const instant = (v) => typeof v === "string" && Number.isFinite(Date.parse(v));
const object = (v) => v && typeof v === "object" && !Array.isArray(v);
const osKeys = ["cpu_nonidle_bp", "load_1_milli", "load_5_milli", "load_15_milli", "ram_kib", "available_ram_kib",
  "root_kib", "available_root_kib", "root_read_bytes_per_second", "root_write_bytes_per_second", "cpu_window_ms", "disk_window_ms", "io_some_avg10_bp", "memory_some_avg10_bp"];
export const runnerKeys = ["active", "idle", "provisioning", "retiring", "held", "reserved", "other"];

export function validateFleetHistory(points) {
  if (!Array.isArray(points) || points.length > 1000 || points.some((point, i) => !object(point) || !instant(point.sampled_at) ||
    (i > 0 && Date.parse(points[i - 1]?.sampled_at) >= Date.parse(point.sampled_at)) ||
    (!point.os && !point.runner_states) ||
    (point.os !== undefined && (!object(point.os) || !metricInteger(point.os.observed_unix_ms) || point.os.observed_unix_ms <= 0 ||
      point.os.observed_unix_ms > Date.parse(point.sampled_at) + 2000 || point.os.observed_unix_ms < Date.parse(point.sampled_at) - 60_000 ||
      osKeys.some(key => point.os[key] !== undefined && !metricInteger(point.os[key])) || point.os.cpu_nonidle_bp > 10000 || point.os.io_some_avg10_bp > 10000 || point.os.memory_some_avg10_bp > 10000 ||
      point.os.available_ram_kib > point.os.ram_kib || point.os.available_root_kib > point.os.root_kib)) ||
    (point.charged !== undefined && (!point.runner_states || !object(point.charged) ||
      ["cpu_millis", "ram_mib", "disk_mib", "runners"].some(key => !metricInteger(point.charged[key])))) ||
    (point.runner_states !== undefined && (!object(point.runner_states) || runnerKeys.some(key => !metricInteger(point.runner_states[key])) ||
      !instant(point.runner_observed_at) || Date.parse(point.runner_observed_at) > Date.parse(point.sampled_at))))) {
    throw new Error("Server history returned an unsupported observation.");
  }
  return points;
}

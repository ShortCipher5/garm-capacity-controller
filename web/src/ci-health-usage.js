// Per-job resource usage wire contract and display helpers. The shape
// validated here mirrors internal/cihealth's VerifiedJobUsageRecord.Wire
// projection exactly: omission reasons are explicit states, never zeros, and
// unavailable/stale records carry no measured numbers at all.

const usageStates = ["unavailable", "stale", "partial", "verified"];
const usageReasons = [
  "provider_origin_join_unsupported",
  "attribution_evidence_mismatch",
  "stale_evidence",
  "unbracketed_samples",
  "counter_discontinuity",
  "job_too_short_uncaptured",
  "overlapping_jobs",
  "disk_not_independently_measured",
  "disk_unsupported_by_sources",
  "collection_unavailable",
];
const maxInt64 = "9223372036854775807";
const maxUint64 = "18446744073709551615";
const maxUsageSamples = 4096;

const object = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const exactKeys = (value, required, optional = []) => object(value) &&
  required.every((key) => Object.hasOwn(value, key)) &&
  Object.keys(value).every((key) => required.includes(key) || optional.includes(key));
function decimal(value, allowZero = true, limit = maxInt64) {
  return typeof value === "string" &&
    value.trim() === value &&
    ((allowZero && value === "0") || /^[1-9][0-9]{0,19}$/.test(value)) &&
    (value.length < limit.length || (value.length === limit.length && value <= limit));
}
function timestamp(value) {
  if (typeof value !== "string") return null;
  const m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/.exec(value);
  if (!m || m[1].startsWith("0000") || m[0] !== value) return null;
  const seconds = Date.parse(m[1] + "Z");
  if (!Number.isFinite(seconds) || new Date(seconds).toISOString().slice(0, 19) !== m[1]) return null;
  const fraction = BigInt((m[2] ?? "").padEnd(9, "0"));
  if (m[1] === "0001-01-01T00:00:00" && fraction === 0n) return null;
  return BigInt(seconds) * 1_000_000n + fraction;
}

function validMetric(value, kinds, windowNs, samples) {
  if (samples < 2 || !exactKeys(value, ["covered_ns", "complete"], kinds)) return false;
  if (!decimal(value.covered_ns, false) || typeof value.complete !== "boolean" ||
      !kinds.every((key) => Object.hasOwn(value, key) && decimal(value[key]))) return false;
  // Cross-field consistency: coverage can never exceed the window, and the
  // completeness flag must agree with exact full coverage. A malformed pair
  // hides holes or invents coverage, so the boundary refuses it.
  const covered = BigInt(value.covered_ns);
  if (covered > windowNs || value.complete !== (covered === windowNs)) return false;
  if (Object.hasOwn(value, "average_millicpu") && Object.hasOwn(value, "peak_interval_millicpu") &&
      BigInt(value.average_millicpu) > BigInt(value.peak_interval_millicpu)) return false;
  return true;
}

function validDiskCounter(value, windowNs, samples) {
  if (samples < 2 || !exactKeys(value, ["bytes", "covered_ns", "complete"])) return false;
  if (!decimal(value.bytes, true, maxUint64) || !decimal(value.covered_ns, false) || typeof value.complete !== "boolean") return false;
  const covered = BigInt(value.covered_ns);
  return covered <= windowNs && value.complete === (covered === windowNs);
}

function validDiskGauge(value, windowNs, samples, asOf) {
  if (!exactKeys(value, ["sample_peak_bytes", "gauge_samples", "peak_at", "latest_sample_at"])) return false;
  if (!decimal(value.sample_peak_bytes, true, maxUint64)) return false;
  if (!Number.isInteger(value.gauge_samples) || value.gauge_samples < 1 || value.gauge_samples > samples) return false;
  const peak = timestamp(value.peak_at);
  const latest = timestamp(value.latest_sample_at);
  return peak !== null && latest !== null && peak <= latest && latest <= asOf && latest - peak <= windowNs &&
    (value.gauge_samples !== 1 || peak === latest);
}

const legacyDiskKeys = ["read_bytes", "write_bytes", "used_sample_peak_bytes", "covered_ns", "complete"];

function validDisk(value, windowNs, samples, asOf) {
  if (!exactKeys(value, ["state"], ["reason", "version", "read", "write", "used", ...legacyDiskKeys])) return false;
  if (value.state !== "unavailable" && value.state !== "verified") return false;
  if (Object.hasOwn(value, "reason") && !usageReasons.includes(value.reason)) return false;
  if (value.state === "unavailable") {
    return !["version", "read", "write", "used", ...legacyDiskKeys].some((key) => Object.hasOwn(value, key)) &&
      Object.hasOwn(value, "reason");
  }
  if (Object.hasOwn(value, "reason")) return false; // measured disk carries no omission reason
  if (Object.hasOwn(value, "version")) {
    // Versioned measured shape: read/write counters carry independent
    // coverage; the used gauge is a separate sampled peak. Legacy mixed
    // fields must never be blended into the versioned shape.
    if (value.version !== "disk-measured/v2" || legacyDiskKeys.some((key) => Object.hasOwn(value, key))) return false;
    if (!["read", "write", "used"].some((key) => Object.hasOwn(value, key))) return false;
    if (Object.hasOwn(value, "read") && !validDiskCounter(value.read, windowNs, samples)) return false;
    if (Object.hasOwn(value, "write") && !validDiskCounter(value.write, windowNs, samples)) return false;
    return !Object.hasOwn(value, "used") || validDiskGauge(value.used, windowNs, samples, asOf);
  }
  // Legacy unversioned mixed shape (migration branch). Its shared coverage
  // pair was measured on the read counter only; it is meaningless without
  // read_bytes and is never assigned to writes.
  if (["read", "write", "used"].some((key) => Object.hasOwn(value, key))) return false;
  const quantities = ["read_bytes", "write_bytes", "used_sample_peak_bytes"].filter((key) => Object.hasOwn(value, key));
  if (quantities.length === 0 || !quantities.every((key) => decimal(value[key], true, maxUint64))) return false;
  const hasRead = Object.hasOwn(value, "read_bytes");
  if (samples < 2 && (hasRead || Object.hasOwn(value, "write_bytes"))) return false;
  if (!hasRead) return !Object.hasOwn(value, "covered_ns") && !Object.hasOwn(value, "complete");
  if (!decimal(value.covered_ns, false)) return false;
  const covered = BigInt(value.covered_ns);
  if (covered > windowNs) return false;
  // The legacy producer omitted the false completeness flag.
  return (value.complete ?? false) === (covered === windowNs) &&
    (!Object.hasOwn(value, "complete") || typeof value.complete === "boolean");
}

export function validateCIJobResourceUsage(value) {
  if (!exactKeys(value, ["state", "as_of"], ["reason", "measured"])) return null;
  if (!usageStates.includes(value.state)) return null;
  const withNoObservation = value.as_of === null && (value.state === "unavailable" || value.state === "stale");
  const asOf = timestamp(value.as_of);
  if (!withNoObservation && asOf === null) return null;
  if (Object.hasOwn(value, "reason")) {
    if ((value.state !== "unavailable" && value.state !== "stale") || !usageReasons.includes(value.reason)) return null;
  } else if (value.state === "unavailable" || value.state === "stale") {
    return null; // Omission without a reason hides why usage is absent.
  }
  const measured = value.measured;
  if (value.state === "unavailable" || value.state === "stale") {
    return Object.hasOwn(value, "measured") ? null : value;
  }
  if (!exactKeys(measured, ["samples", "window_ns", "disk"], ["cpu", "ram", "placement"])) return null;
  if (Object.hasOwn(measured, "placement")) {
    const p = measured.placement;
    if (!exactKeys(p, ["server", "profile", "revision", "runner_id"]) ||
        typeof p.server !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(p.server) || p.server.trim() !== p.server ||
        typeof p.profile !== "string" || !/^[a-z0-9-]{1,64}$/.test(p.profile) || p.profile.trim() !== p.profile ||
        !decimal(p.revision, false) || !decimal(p.runner_id, false)) return null;
  }
  if (!Number.isInteger(measured.samples) || measured.samples < 1 || measured.samples > maxUsageSamples) return null;
  if (!decimal(measured.window_ns, false)) return null;
  const windowNs = BigInt(measured.window_ns);
  if (Object.hasOwn(measured, "cpu") && !validMetric(measured.cpu, ["average_millicpu", "peak_interval_millicpu"], windowNs, measured.samples)) return null;
  if (Object.hasOwn(measured, "ram")) {
    const ram = measured.ram;
    if (!object(ram)) return null;
    const optional = [];
    if (Object.hasOwn(ram, "covered_ns")) optional.push("covered_ns", "complete", "mean_bytes");
    if (Object.hasOwn(ram, "sample_peak_bytes")) optional.push("sample_peak_bytes", "gauge_samples");
    if (!exactKeys(ram, [], optional) || optional.length === 0) return null;
    if (Object.hasOwn(ram, "covered_ns")) {
      // A time-weighted RAM mean requires two known gauge endpoints.
      if (!decimal(ram.covered_ns, false) || typeof ram.complete !== "boolean" || !decimal(ram.mean_bytes) ||
          !Object.hasOwn(ram, "sample_peak_bytes") || !Number.isInteger(ram.gauge_samples) || ram.gauge_samples < 2) return null;
      if (BigInt(ram.covered_ns) > windowNs || ram.complete !== (BigInt(ram.covered_ns) === windowNs)) return null;
    }
    if (Object.hasOwn(ram, "sample_peak_bytes")) {
      // The retained backend constrains both RAM quantities to int63. Keep
      // them as decimal strings (including zero) and compare without rounding.
      if (!decimal(ram.sample_peak_bytes) || !Number.isInteger(ram.gauge_samples) ||
          ram.gauge_samples < 1 || ram.gauge_samples > measured.samples ||
          (Object.hasOwn(ram, "mean_bytes") && BigInt(ram.mean_bytes) > BigInt(ram.sample_peak_bytes))) return null;
    }
  }
  if (!validDisk(measured.disk, windowNs, measured.samples, asOf) ||
      (!Object.hasOwn(measured, "cpu") && !Object.hasOwn(measured, "ram") && measured.disk.state !== "verified")) return null;
  // Verified describes complete CPU and time-weighted RAM for the whole job,
  // not an isolated gauge or disk measurement. Keep a producer's conservative
  // Partial label even if both CPU and RAM look complete (legacy responses).
  if (value.state === "verified" && (measured.cpu?.complete !== true || measured.ram?.complete !== true)) return null;
  return value;
}

const stateLabels = {unavailable: "Unavailable", stale: "Stale", partial: "Partial", verified: "Verified"};
const reasonTexts = {
  provider_origin_join_unsupported: "No documented source proves the runner's original provider allocation. A name, mutable provider label, timing, or separately authenticated reads cannot supply the join, so no resource numbers are shown.",
  attribution_evidence_mismatch: "The job assignment, stock row and instance evidence do not agree exactly, so nothing is attributed.",
  stale_evidence: "The observation expired before it could be verified. Load a fresh snapshot.",
  unbracketed_samples: "Resource samples do not positively bracket the exact job window; missing coverage is not zero.",
  counter_discontinuity: "Resource counters decreased, so a replacement or counter reset cannot be stitched into this job.",
  job_too_short_uncaptured: "The job ended before any sample covered it. Its usage is uncaptured, not zero.",
  overlapping_jobs: "Another job overlapped this runner window, so attribution to this job alone is ambiguous.",
  disk_not_independently_measured: "Disk usage is not independently measured for this job; host free disk is not job usage.",
  disk_unsupported_by_sources: "Per-job disk measurement is unsupported by the bound source for this runner; no disk usage is inferred.",
  collection_unavailable: "Verified resource collection is not available for this job.",
};

export function ciUsageStateLabel(state) { return stateLabels[state] ?? "Unavailable"; }
export function ciUsageReasonText(reason) { return reasonTexts[reason] ?? "Verified usage is not available for this job."; }

// ciUsageDiskView normalizes the versioned and legacy measured disk shapes
// into one display model. Read and write keep independent coverage; the
// used-space gauge is a sampled peak without interval coverage. For legacy
// mixed payloads the shared coverage pair was measured on the read counter
// only: it is shown for reads and is never assigned to writes, and the
// legacy gauge has no sample count or peak time to show.
export function ciUsageDiskView(disk) {
  if (!object(disk) || disk.state !== "verified") {
    return {state: "unavailable", reason: object(disk) && typeof disk.reason === "string" ? disk.reason : undefined};
  }
  if (disk.version === "disk-measured/v2") {
    return {
      state: "verified",
      read: object(disk.read) ? {bytes: disk.read.bytes, covered: disk.read.covered_ns, complete: disk.read.complete} : null,
      write: object(disk.write) ? {bytes: disk.write.bytes, covered: disk.write.covered_ns, complete: disk.write.complete} : null,
      used: object(disk.used) ? {
        peak: disk.used.sample_peak_bytes, samples: disk.used.gauge_samples,
        peakAt: disk.used.peak_at, latestAt: disk.used.latest_sample_at,
      } : null,
    };
  }
  return {
    state: "verified",
    read: Object.hasOwn(disk, "read_bytes")
      ? {bytes: disk.read_bytes, covered: disk.covered_ns, complete: disk.complete ?? false}
      : null,
    write: Object.hasOwn(disk, "write_bytes") ? {bytes: disk.write_bytes, covered: null, complete: null} : null,
    used: Object.hasOwn(disk, "used_sample_peak_bytes") ? {peak: disk.used_sample_peak_bytes, samples: null, peakAt: null, latestAt: null} : null,
  };
}

export function ciUsageCoverage(coveredNanoseconds, windowNanoseconds) {
  const covered = BigInt(coveredNanoseconds), window = BigInt(windowNanoseconds);
  if (window <= 0n) return null;
  const percent = (100n * covered) / window;
  return covered >= window ? "100%" : percent + "%";
}

export function ciByteText(value) {
  const n = BigInt(value);
  if (n < 1024n) return n + " B";
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let scaled = n, unit = "B";
  for (const next of units) {
    if (scaled < 1024n) break;
    scaled /= 1024n;
    unit = next;
  }
  return scaled + " " + unit;
}

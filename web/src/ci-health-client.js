import {validateCIJobResourceUsage} from "./ci-health-usage.js";

const maxInt64 = "9223372036854775807";
const maxSize = 1 << 20;
const phases = ["queued", "running", "completed", "skipped", "unknown"];
const terminalConclusions = ["success", "failure", "cancelled", "timed_out", "other_terminal"];
export const ciHealthEndpoint = "/admin/api/v1/ci-health";
export const ciJobHandleHeader = "X-GARM-CI-Job-Handle";
export const ciRunHandleHeader = "X-GARM-CI-Run-Handle";
export const validCIJobHandle = (handle) => typeof handle === "string" &&
  /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(handle);
export const validCIRunHandle = validCIJobHandle;

export function validateCIJobDestination(value, selection) {
  const fields = ["source", "repository_id", "workflow_id", "run_id", "attempt", "job_id"];
  if (!exactKeys(value, ["url", ...fields]) || !selection || !validCIJobHandle(selection.handle) ||
      !fields.every(key => Object.hasOwn(selection, key) && value[key] === selection[key]) ||
      typeof value.source !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(value.source) ||
      !fields.slice(1).every(key => decimal(value[key])) || typeof value.url !== "string") return null;
  return qualifiedCIJobURL(value.url, value.run_id, value.job_id);
}

export function validateCIRunDestination(value, selection) {
  const fields = ["source", "repository_id", "workflow_id", "run_id", "attempt"];
  if (!exactKeys(value, ["url", ...fields]) || !selection || !validCIRunHandle(selection.handle) ||
      !fields.every(key => Object.hasOwn(selection, key) && value[key] === selection[key]) ||
      typeof value.source !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(value.source) ||
      !fields.slice(1).every(key => decimal(value[key])) || typeof value.url !== "string") return null;
  return qualifiedCIRunURL(value.url, value.run_id);
}

export function qualifiedCIJobURL(url, run, job) {
  if (typeof url !== "string" || !decimal(run) || !decimal(job)) return null;
  const match = /^https:\/\/github\.com\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/actions\/runs\/([1-9][0-9]{0,18})\/job\/([1-9][0-9]{0,18})$/.exec(url);
  return match && match[0] === url && match[1] === run && match[2] === job ? url : null;
}

// The logical run destination is shared by every retry; it cannot identify
// an exact attempt or job and never points outside the canonical host.
export function qualifiedCIRunURL(url, run) {
  if (typeof url !== "string" || !decimal(run)) return null;
  const match = /^https:\/\/github\.com\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/actions\/runs\/([1-9][0-9]{0,18})$/.exec(url);
  return match && match[0] === url && match[1] === run ? url : null;
}
const lifetime = 120_000; // Same display lifetime as the owner API.
const trendWeek = 7 * 24 * 60 * 60 * 1000;

const object = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
function exactKeys(value, required, optional = []) {
  return object(value) &&
    required.every((key) => Object.hasOwn(value, key)) &&
    Object.keys(value).every((key) => required.includes(key) || optional.includes(key));
}
function decimal(value, allowZero = false) {
  return typeof value === "string" &&
    value.trim() === value &&
    ((allowZero && value === "0") || /^[1-9][0-9]{0,18}$/.test(value)) &&
    (value.length < 19 || value <= maxInt64);
}

function timestamp(value) {
  if (typeof value !== "string") return null;
  const m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/.exec(value);
  if (!m || m[1].startsWith("0000") || m[0] !== value) return null;
  const seconds = Date.parse(m[1] + "Z");
  if (!Number.isFinite(seconds) || new Date(seconds).toISOString().slice(0,19) !== m[1]) return null;
  const fraction = (m[2] ?? "").padEnd(9, "0");
  return {exact: m[1] + "." + fraction, milliseconds: seconds + Number(fraction.slice(0,3))};
}

function validStatusObservation(row, through) {
  if (!Object.hasOwn(row, "status_observed_at")) return true;
  const status = timestamp(row.status_observed_at);
  return status !== null && status.exact <= through.exact;
}

function validSpan(row, key, permitted, lowerBound = false) {
  if (!Object.hasOwn(row, key)) return true;
  const span = row[key];
  return permitted && exactKeys(span, ["basis", "nanoseconds"]) &&
    (span.basis === "observed_endpoints" || lowerBound && span.basis === "observed_lower_bound") &&
    decimal(span.nanoseconds, true);
}

function validConclusion(row) {
  if (!Object.hasOwn(row, "conclusion")) return true;
  return (row.status === "completed" && terminalConclusions.includes(row.conclusion)) ||
    (row.status === "skipped" && row.conclusion === "other_terminal");
}

const count = (n, max) => Number.isInteger(n) && n >= 0 && n <= max;
function validRetainedMetric(metric, max) {
  const fields = ["observed", "success", "failure", "other", "active", "unknown"];
  if (!exactKeys(metric, fields, ["completed", "duration"]) || !fields.every((key) => count(metric[key], max)) ||
      metric.observed !== fields.slice(1).reduce((n, key) => n + metric[key], 0)) return false;
  const maxCompleted = metric.observed - metric.active;
  const completed = Object.hasOwn(metric, "completed") ? metric.completed : undefined;
  if (Object.hasOwn(metric, "completed") &&
      (!count(completed, maxCompleted) || completed < metric.success + metric.failure)) return false;
  if (!Object.hasOwn(metric, "duration")) return true;
  const d = metric.duration;
  return exactKeys(d, ["samples", "mean_ns", "p95_ns"], ["p50_ns"]) && count(d.samples, completed ?? maxCompleted) &&
    d.samples > 0 && decimal(d.mean_ns, true) && decimal(d.p95_ns, true) &&
    (!Object.hasOwn(d, "p50_ns") || decimal(d.p50_ns, true) && BigInt(d.p50_ns) <= BigInt(d.p95_ns));
}

function validRetainedHistory(history, observed, scopes) {
  if (!exactKeys(history, ["expires_at", "coverage", "test_results", "workflows"]) ||
      history.coverage !== "retained_subset" || history.test_results !== "unavailable" ||
      !Array.isArray(history.workflows) || !history.workflows.length || history.workflows.length > scopes.size) return false;
  const expiry = timestamp(history.expires_at);
  if (!expiry || expiry.exact <= observed.exact || expiry.milliseconds > observed.milliseconds + lifetime) return false;
  const seen = new Set();
  for (const w of history.workflows) {
    if (!exactKeys(w, ["source", "repository_id", "workflow_id", "previous", "current"], ["selection_limited", "completed_attempts", "detail_limited"]) ||
        typeof w.source !== "string" || !decimal(w.repository_id) || !decimal(w.workflow_id) ||
        (Object.hasOwn(w, "selection_limited") && !["attempts", "records"].includes(w.selection_limited))) return false;
    const key = [w.source, w.repository_id, w.workflow_id].join(":");
    if (seen.has(key) || !scopes.has(key)) return false;
    seen.add(key);
    if (Object.hasOwn(w, "detail_limited") && w.detail_limited !== true) return false;
    if (Object.hasOwn(w, "completed_attempts")) {
      const rows = w.completed_attempts;
      if (!Array.isArray(rows) || rows.length === 0 || rows.length > 12 ||
          !rows.every(a => a.source === w.source && a.repository_id === w.repository_id &&
            a.workflow_id === w.workflow_id && a.status === "completed" &&
            Array.isArray(a.jobs) && a.jobs.every(j => !Object.hasOwn(j, "resource_usage") &&
              Array.isArray(j.steps) && j.steps.length === 0)) ||
          rows.reduce((sum, a) => sum + a.jobs.length, 0) > 64) return false;
      const start = timestamp(w.previous?.from);
      if (!start || !rows.every(a => timestamp(a.observed_at)?.exact >= start.exact)) return false;
      validateCIHealthSnapshot({state: "observed", observed_at: w.current?.to, timing: {attempts: rows}});
    }
    let retainedAttempts = 0;
    let retainedRecords = 0;
    let recoveryWindows = 0;
    let recovered = 0;
    let possibleRecovered = 0;
    let end = null;
    for (const window of [w.previous, w.current]) {
      if (!exactKeys(window, ["from", "to", "initial", "retries"], ["recovered_initial_failures"])) return false;
      const from = timestamp(window.from), to = timestamp(window.to);
      if (!from || !to || to.milliseconds - from.milliseconds !== trendWeek ||
          from.exact.slice(20) !== to.exact.slice(20) || (end && from.exact !== end.exact)) return false;
      end = to;
      for (const [bucket, initial] of [[window.initial, true], [window.retries, false]]) {
        if (!exactKeys(bucket, ["distinct_runs", "attempts", "jobs", "steps"]) ||
            !validRetainedMetric(bucket.attempts, 64) || !validRetainedMetric(bucket.jobs, 12000) ||
            !validRetainedMetric(bucket.steps, 12000) || !count(bucket.distinct_runs, bucket.attempts.observed) ||
            (initial && bucket.distinct_runs !== bucket.attempts.observed) ||
            (!bucket.distinct_runs && (bucket.attempts.observed || bucket.jobs.observed || bucket.steps.observed)) ||
            (!bucket.jobs.observed && bucket.steps.observed)) return false;
        retainedAttempts += bucket.attempts.observed;
        retainedRecords += bucket.attempts.observed + bucket.jobs.observed + bucket.steps.observed;
      }
      if (Object.hasOwn(window, "recovered_initial_failures")) {
        if (!count(window.recovered_initial_failures, window.initial.attempts.failure)) return false;
        recoveryWindows++;
        recovered += window.recovered_initial_failures;
      }
      possibleRecovered += Math.min(window.retries.attempts.success, window.retries.distinct_runs);
    }
    if (end.exact !== observed.exact || retainedAttempts > 64 || retainedRecords > 12000 ||
        (recoveryWindows !== 0 && recoveryWindows !== 2) || recovered > possibleRecovered) return false;
  }
  return true;
}

function validRetainedUsage(usage, history, observed) {
  const expires = timestamp(usage?.expires_at), historyExpires = timestamp(history?.expires_at);
  if (!exactKeys(usage, ["expires_at", "jobs"], ["selection_limited"]) || !expires || !historyExpires ||
      expires.exact <= observed.exact || expires.exact > historyExpires.exact ||
      (Object.hasOwn(usage, "selection_limited") && usage.selection_limited !== true) ||
      !Array.isArray(usage.jobs) || usage.jobs.length === 0 || usage.jobs.length > 32) return false;
  const scopes = new Set(history.workflows.map(w => [w.source, w.repository_id, w.workflow_id].join(":")));
  const seen = new Set();
  for (const row of usage.jobs) {
    if (!exactKeys(row, ["source", "repository_id", "workflow_id", "run_id", "attempt", "job_id", "resource_usage"]) ||
        typeof row.source !== "string" || !["repository_id", "workflow_id", "run_id", "attempt", "job_id"].every(key => decimal(row[key])) ||
        !scopes.has([row.source, row.repository_id, row.workflow_id].join(":"))) return false;
    const key = ciJobKey(row, row.job_id);
    const measured = validateCIJobResourceUsage(row.resource_usage);
    if (seen.has(key) || !measured || (measured.as_of !== null && timestamp(measured.as_of).exact > observed.exact)) return false;
    seen.add(key);
  }
  return true;
}

// Authenticated writer history keeps original reservations separate from
// resource measurements. A completion and its execution must agree exactly.
function validRecordedJobs(view, observed, scopes, handles) {
  if (!exactKeys(view, ["expires_at", "jobs"], ["selection_limited"]) ||
      !Array.isArray(view.jobs) || view.jobs.length < 1 || view.jobs.length > 128 ||
      (Object.hasOwn(view, "selection_limited") && view.selection_limited !== true)) return false;
  const expiry = timestamp(view.expires_at);
  if (!expiry || expiry.exact <= observed.exact || expiry.milliseconds > observed.milliseconds + lifetime ||
      expiry.milliseconds === observed.milliseconds + lifetime && expiry.exact.slice(-6) > observed.exact.slice(-6)) return false;
  const seen = new Set();
  const ns = at => BigInt(at.milliseconds) * 1_000_000n + BigInt(at.exact.slice(-6));
  for (const j of view.jobs) {
    const ids = ["repository_id", "workflow_id", "run_id", "attempt", "job_id", "runner_id"];
    if (!exactKeys(j, ["source", ...ids, "observed_at", "started_at", "server", "allocated_millicpu", "allocated_ram_mib", "allocated_disk_mib"],
        ["timeline","group_id","placement_to_create","bootstrap_claim_to_receipt","start_to_assignment_record","completion_record_to_release","stop_to_release","placement_to_release","create_to_start_claim", "completed_at", "conclusion", "execution", "profile", "revision", "run_link_handle", "job_link_handle", "measured_runner_allocation", "first_sample_at", "last_sample_at"]) ||
        !ids.every(k => decimal(j[k])) || !scopes.has([j.source, j.repository_id, j.workflow_id].join(":")) ||
        typeof j.server !== "string" || !j.server.length || j.server.length > 256 || /[\u0000-\u001f\u007f]/.test(j.server) ||
        !["allocated_millicpu", "allocated_ram_mib", "allocated_disk_mib"].every(k => decimal(j[k], true)) ||
        Object.hasOwn(j, "profile") !== Object.hasOwn(j, "revision") ||
        Object.hasOwn(j, "profile") && (!/^[a-z0-9-]{1,64}$/.test(j.profile) || typeof j.profile !== "string" || j.profile.trim() !== j.profile || !decimal(j.revision))) return false;
    const at = timestamp(j.observed_at), start = timestamp(j.started_at);
    if (!at || !start || start.exact > at.exact || at.exact > observed.exact ||
        ns(observed) - ns(at) > 30n * 86400n * 1_000_000_000n) return false;
    if (Object.hasOwn(j, "conclusion") && (!j.completed_at || !terminalConclusions.includes(j.conclusion))) return false;
    if(Object.hasOwn(j,"group_id") && (typeof j.group_id!=="string"||!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(j.group_id)))return false;
    if(Object.hasOwn(j,"timeline")){
      const stages=["lane_reserved","queued_at","first_queued_observed_at","placement","create_authorized","created_observed","start_authorized","started_observed","registration_observed","assignment_observed","delete_authorized","process_retired","delete_observed","released"];
      if(!exactKeys(j.timeline,[],stages)||Object.values(j.timeline).some(t=>!timestamp(t)||timestamp(t).exact>observed.exact))return false;
      for(const k of ["queued_at","first_queued_observed_at"])if(j.timeline[k]&&timestamp(j.timeline[k]).exact>start.exact)return false;
    }
    if (!["placement_to_create","bootstrap_claim_to_receipt","start_to_assignment_record","completion_record_to_release","stop_to_release","placement_to_release","create_to_start_claim"].every(k=>validSpan(j,k,true))) return false;
    if (Object.hasOwn(j, "completed_at") !== Object.hasOwn(j, "execution")) return false;
    if (Object.hasOwn(j, "completed_at")) {
      const end = timestamp(j.completed_at);
      if (!end || end.exact > at.exact || end.exact < start.exact || !validSpan(j, "execution", true) ||
          BigInt(j.execution.nanoseconds) !== ns(end) - ns(start)) return false;
    }
    if (Object.hasOwn(j,"first_sample_at") !== Object.hasOwn(j,"measured_runner_allocation") ||
        Object.hasOwn(j,"last_sample_at") !== Object.hasOwn(j,"measured_runner_allocation")) return false;
    if (Object.hasOwn(j, "measured_runner_allocation")) {
      const m = j.measured_runner_allocation;
      const first = timestamp(j.first_sample_at), last = timestamp(j.last_sample_at), end = timestamp(j.completed_at);
      if (!j.execution || !first || !last || !end || first.exact < start.exact || last.exact <= first.exact || last.exact > end.exact ||
          !m || m.window_ns !== j.execution.nanoseconds || m.samples > 241 || m.samples < 2 ||
          Object.hasOwn(m,"placement") || !m.disk || !["unavailable", "verified"].includes(m.disk.state) ||
          !validateCIJobResourceUsage({state:"partial", as_of:j.observed_at, measured:m})) return false;
    }
    for (const k of ["run_link_handle", "job_link_handle"]) {
      if (!Object.hasOwn(j, k)) continue;
      if (!validCIJobHandle(j[k]) || handles.has(j[k])) return false;
      handles.add(j[k]);
    }
    const key = ciJobKey(j, j.job_id);
    if (seen.has(key)) return false;
    seen.add(key);
  }
  return true;
}

export function validateCIHealthSnapshot(value) {
  const fail = () => { throw new Error("CI Health response unavailable."); };
  if (!exactKeys(value, ["state", "timing"], ["observed_at", "coverage", "history", "usage_expires_at", "retained_usage", "recorded_jobs"]) ||
      !exactKeys(value.timing, ["attempts"]) || !Array.isArray(value.timing.attempts) ||
      value.timing.attempts.length > 25) fail();
  if (value.state === "unavailable") {
    if (!exactKeys(value, ["state", "timing"]) || value.timing.attempts.length !== 0) fail();
    return value;
  }
  const observed = timestamp(value.observed_at);
  if (value.state !== "observed" || !observed ||
      (Object.hasOwn(value, "coverage") && !["observed_subset", "bounded_partial"].includes(value.coverage))) fail();

  const attempts = new Set();
  const scopes = new Set();
  let jobCount = 0;
  let stepCount = 0;
  const handles = new Set();
  const invalidUsage = new Set();
  let validUsage = 0;
  for (const a of value.timing.attempts) {
    if (!exactKeys(a, ["source", "repository_id", "workflow_id", "run_id", "attempt", "observed_at", "status", "jobs"], ["wall", "elapsed", "conclusion", "status_observed_at", "run_link_handle"]) ||
        typeof a.source !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(a.source) || a.source.trim() !== a.source ||
        ![a.repository_id, a.workflow_id, a.run_id, a.attempt].every((id) => decimal(id)) ||
        (Object.hasOwn(a, "run_link_handle") && (!validCIRunHandle(a.run_link_handle) || handles.has(a.run_link_handle))) ||
        !phases.includes(a.status) || !validConclusion(a) || !validSpan(a, "wall", a.status === "completed") ||
        !validSpan(a, "elapsed", a.status === "running") || !Array.isArray(a.jobs) ||
        a.jobs.length > 250 - jobCount) fail();
    const at = timestamp(a.observed_at);
    const id = ciAttemptKey(a);
    if (!at || at.exact > observed.exact || !validStatusObservation(a, at) || attempts.has(id)) fail();
    attempts.add(id);
    if (a.run_link_handle) handles.add(a.run_link_handle);
    scopes.add([a.source, a.repository_id, a.workflow_id].join(":"));
    jobCount += a.jobs.length;
    const jobs = new Set();
    for (const j of a.jobs) {
      if (!exactKeys(j, ["id", "status", "steps"], ["queue", "waiting", "creation_to_start", "execution", "elapsed", "conclusion", "job_link_handle", "status_observed_at", "resource_usage"]) ||
          !validStatusObservation(j, at) ||
          (Object.hasOwn(j, "job_link_handle") && (!validCIJobHandle(j.job_link_handle) || handles.has(j.job_link_handle))) ||
          !decimal(j.id) || jobs.has(j.id) || !phases.includes(j.status) || !validConclusion(j) ||
          !validSpan(j, "queue", ["running", "completed"].includes(j.status), true) ||
          !validSpan(j, "waiting", j.status === "queued", true) ||
          !validSpan(j, "creation_to_start", ["running", "completed"].includes(j.status)) ||
          !validSpan(j, "execution", j.status === "completed") ||
          !validSpan(j, "elapsed", j.status === "running") || !Array.isArray(j.steps) ||
          j.steps.length > 1000 - stepCount) fail();
      // Usage is supplemental to exact timing and navigation. Refuse a
      // malformed attachment without discarding the verified identity row.
      if (Object.hasOwn(j, "resource_usage")) {
        if (validateCIJobResourceUsage(j.resource_usage) === null) invalidUsage.add(j);
        else validUsage++;
      }
      jobs.add(j.id);
      if (j.job_link_handle) handles.add(j.job_link_handle);
      stepCount += j.steps.length;
      const steps = new Set();
      for (const s of j.steps) {
        if (!exactKeys(s, ["number", "status"], ["execution", "elapsed", "conclusion"]) ||
            !decimal(s.number) || steps.has(s.number) || !phases.includes(s.status) || !validConclusion(s) ||
            !validSpan(s, "execution", s.status === "completed") ||
            !validSpan(s, "elapsed", s.status === "running")) fail();
        steps.add(s.number);
      }
    }
  }
  if (Object.hasOwn(value, "recorded_jobs") && (!["observed_subset", "bounded_partial"].includes(value.coverage) || !validRecordedJobs(value.recorded_jobs, observed, scopes, handles))) fail();
  if (Object.hasOwn(value, "history") &&
      (value.coverage !== "observed_subset" || !validRetainedHistory(value.history, observed, scopes))) fail();
  if (Object.hasOwn(value, "retained_usage") && !validRetainedUsage(value.retained_usage, value.history, observed)) {
    const {retained_usage, ...timing} = value;
    value = timing;
  }
  // Older producers can supply usage without a display deadline. Drop all
  // usage without a valid lease, or just the invalid rows with a valid one.
  // Keep exact timing, history and navigation and never synthesize usage.
  const dropAllUsage = validUsage === 0 || ciUsageExpiry(value) === null;
  if (invalidUsage.size === 0 && (!dropAllUsage ||
      (validUsage === 0 && !Object.hasOwn(value, "usage_expires_at")))) return value;
  const {usage_expires_at, ...plain} = value;
  const attemptsWithUsage = value.timing.attempts.map(attempt => ({...attempt, jobs: attempt.jobs.map(job => {
    if (!Object.hasOwn(job, "resource_usage") || (!dropAllUsage && !invalidUsage.has(job))) return job;
    const {resource_usage, ...timingJob} = job;
    return timingJob;
  })}));
  return {...(dropAllUsage ? plain : value), timing: {attempts: attemptsWithUsage}};
}

export function ciAttemptKey(a) {
  return [a.source, a.repository_id, a.workflow_id, a.run_id, a.attempt].join(":");
}

export function ciJobKey(attempt, jobID) {
  return ciAttemptKey(attempt) + ":" + jobID;
}

export function ciStepKey(attempt, jobID, stepNumber) {
  return ciJobKey(attempt, jobID) + ":" + stepNumber;
}

export function ciHealthExpiry(value) {
  if (value?.state !== "observed") return -Infinity;
  const limit = (timestamp(value.observed_at)?.milliseconds ?? -Infinity) + lifetime;
  return value.recorded_jobs ? Math.min(limit, timestamp(value.recorded_jobs.expires_at)?.milliseconds ?? -Infinity) : limit;
}
export function ciHealthFresh(value, now) {
  const at = value?.state === "observed" ? timestamp(value.observed_at) : null;
  return at !== null && observedAtNotFuture(at, now) && now < ciHealthExpiry(value);
}
function observedAtNotFuture(at, now) {
  return Number.isFinite(now) && at.milliseconds <= now;
}

// Anchor display lifetime once, to the earlier of the server wall deadline
// and the same remaining interval measured by the browser monotonic clock.
// A backwards wall-clock adjustment cannot extend an accepted lease.
export function ciHealthLease(value, wall = Date.now(), monotonic = performance.now()) {
  if (!ciHealthFresh(value, wall) || !Number.isFinite(monotonic) || monotonic < 0) return null;
  const wallDeadline = ciHealthExpiry(value);
  return Object.freeze({wallDeadline, accepted: monotonic, monotonicDeadline: monotonic + (wallDeadline - wall)});
}

export function ciHealthLeaseRemaining(value, lease, wall = Date.now(), monotonic = performance.now()) {
  if (!lease || !ciHealthFresh(value, wall) || !Number.isFinite(monotonic) || monotonic < lease.accepted) return 0;
  return Math.max(0, Math.min(lease.wallDeadline - wall, lease.monotonicDeadline - monotonic));
}

// Round submillisecond expiry down. Compare its remaining fractional digits
// as well, so even a one-nanosecond extension beyond the timing limit fails.
export function ciUsageExpiry(value) {
  const at = timestamp(value?.observed_at);
  const expires = timestamp(value?.usage_expires_at);
  if (!at || !expires || expires.exact <= at.exact) return null;
  const limit = at.milliseconds + lifetime;
  if (expires.milliseconds > limit ||
      (expires.milliseconds === limit && expires.exact.slice(-6) > at.exact.slice(-6))) return null;
  return expires.milliseconds;
}

function boundedCILease(value, wallDeadline, wall, monotonic) {
  const timing = ciHealthLease(value, wall, monotonic);
  if (!timing || wallDeadline == null || wallDeadline <= wall || wallDeadline > timing.wallDeadline) return null;
  return Object.freeze({wallDeadline, accepted: monotonic, monotonicDeadline: monotonic + (wallDeadline - wall)});
}

export function ciUsageLease(value, wall = Date.now(), monotonic = performance.now()) {
  return boundedCILease(value, ciUsageExpiry(value), wall, monotonic);
}

export function ciHistoryLease(value, wall = Date.now(), monotonic = performance.now()) {
  const expires = timestamp(value?.history?.expires_at);
  return boundedCILease(value, expires?.milliseconds, wall, monotonic);
}

export function ciRetainedUsageLease(value, wall = Date.now(), monotonic = performance.now()) {
  const expires = timestamp(value?.retained_usage?.expires_at);
  return boundedCILease(value, expires?.milliseconds, wall, monotonic);
}

export async function readCIHealthBody(response, signal) {
  return validateCIHealthSnapshot(await readCIHealthJSON(response, signal, maxSize));
}

export async function readCIJobDestinationBody(response, signal, selection) {
  return validateCIJobDestination(await readCIHealthJSON(response, signal, 1024), selection);
}

export async function readCIRunDestinationBody(response, signal, selection) {
  return validateCIRunDestination(await readCIHealthJSON(response, signal, 1024), selection);
}

export async function readCIHealthJSON(response, signal, limit) {
  if (!/^application\/json(?:\s*;|$)/i.test(response.headers.get("Content-Type") ?? "") || !response.body) {
    throw new Error("CI Health response unavailable.");
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", cancel, {once: true});
  let length = 0, text = "";
  try {
    while (!signal.aborted) {
      const {done, value} = await reader.read();
      if (signal.aborted) break;
      if (done) return JSON.parse(text + decoder.decode());
      length += value.byteLength;
      if (length > limit) break;
      text += decoder.decode(value, { stream: true });
    }
    throw new Error("CI Health response unavailable.");
  } finally {
    // Bounded read on oversized/invalid input; cancellation never starts a request.
    signal.removeEventListener("abort", cancel);
    cancel();
    reader.releaseLock();
  }
}

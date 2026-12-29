"use strict";

const byID = (id) => document.getElementById(id);
const textNode = (kind, text) => {
  const item = document.createElement(kind);
  item.textContent = String(text);
  return item;
};
const value = (n, unit, factor = 1) =>
  typeof n === "number" && Number.isFinite(n) && n >= 0
    ? `${(n / factor).toLocaleString(undefined, { maximumFractionDigits: 1 })} ${unit}`
    : "unobserved";

// Auto Refresh begins after the first rendered snapshot for this token.
// A temporary outage clears the snapshot, not the established polling session.
let autoRefreshSessionReady = false;
let authorizationGeneration = 0;
let measurementTimers = [];
let measurementExpiryChecks = [];
function checkMeasurementExpiry() {
  for (const check of measurementExpiryChecks) check();
}
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) checkMeasurementExpiry();
});
// A bfcache restore can resume without a visibility transition. Revalidate
// all local leases before keeping the restored snapshot on display.
document.defaultView?.addEventListener("pageshow", (event) => {
  if (event.persisted) checkMeasurementExpiry();
});
function clearMeasurementTimers() { for (const timer of measurementTimers) clearTimeout(timer); measurementTimers = []; measurementExpiryChecks = []; }

function clearHostPressure() {
  byID("host-pressure").hidden = true;
  byID("host-pressure-rows").replaceChildren();
}

const hostPressurePlacementLabels = new Map([
  ["authority_unavailable", "Placement advisory authority is unavailable."],
  ["awaiting_current_pressure_window", "Placement advice is waiting for a complete pressure window."],
  ["sustained_pressure_held", "Sustained pressure holds new placement proposals."],
  ["healthy_recovery_requires_operator", "A complete healthy window is available. An operator must confirm recovery for this hold."],
  ["not_blocked_by_pressure", "The latest reviewed window did not block new placement proposals."],
]);

const hostPressureStageLabels = new Map([
  ["awaiting_review", ["unavailable", "Checking the host with both reviewers."]],
  ["review_unavailable", ["unavailable", "Host review is unavailable."]],
  ["awaiting_capture", ["unavailable", "Waiting for a host pressure reading."]],
  ["capture_unavailable", ["unavailable", "The host pressure reading could not be collected."]],
  ["current", ["current", "Host pressure reading is current."]],
  ["stale", ["stale", "The previous host pressure reading has expired."]],
]);

function renderHostPressure(observed, requestElapsed) {
  const rows = observed.host_pressure;
  if (!Array.isArray(rows) || rows.length === 0 || rows.length > 8) return;
  const labels = new Set();
  for (const row of rows) {
    if (typeof row?.host !== "string" || !/^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/.test(row.host) || labels.has(row.host)) return;
    labels.add(row.host);
  }

  const serverTime = (raw) => typeof raw === "string" &&
    /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)$/.test(raw) ? Date.parse(raw) : NaN;
  const snapshotAt = serverTime(observed.observed_at);
  const container = byID("host-pressure-rows");
  const bytes = (n) => value(Number.isSafeInteger(n) ? n : null, "MiB", 1048576);
  const psi = (n) => Number.isSafeInteger(n) && n >= 0 && n <= 10000 ? (n / 100).toFixed(2) + " %" : "unobserved";
  const fullPressure = (readings, prefix) => [10, 60, 300].map(seconds => {
    const key = `${prefix}FullAvg${seconds}Hundredths`;
    return `${seconds}s ${psi(Object.hasOwn(readings, key) ? readings[key] : undefined)}`;
  }).join(", ");
  const swap = (n) => {
    if (!Number.isFinite(n) || n < 0 || n > Number.MAX_SAFE_INTEGER) return "unobserved";
    return n > 0 && n < 0.1 ? "<0.1 pages/s" : value(n, "pages/s");
  };
  rows.forEach((row, i) => {
    const host = document.createElement("section");
    const heading = textNode("h3", `Host pressure: ${row.host}`);
    heading.id = `host-pressure-host-${i}`;
    host.setAttribute("aria-labelledby", heading.id);
    const line = textNode("p", "Host pressure measurements are unavailable.");
    host.append(heading, line);
    const placement = observed.host_pressure_placement;
    if (placement?.host === row.host) {
      const reason = hostPressurePlacementLabels.get(placement.reason);
      if (reason) {
        const revision = Number.isSafeInteger(placement.hold_revision) && placement.hold_revision > 0
          ? ` Hold revision ${placement.hold_revision}.` : "";
        host.append(textNode("p", reason + revision));
      }
    }

    container.append(host);

    const label = hostPressureStageLabels.get(row.stage);
    let stageLine;
    const showStage = (label) => {
      if (!stageLine) {
        stageLine = textNode("p", label);
        host.append(stageLine);
      } else {
        stageLine.textContent = label;
      }
    };
    const expire = () => {
      line.textContent = "Host pressure reading is stale. No current measurement.";
      if (stageLine || (label?.[0] === row.status && row.status !== "unavailable")) {
        showStage(hostPressureStageLabels.get("stale")[1]);
      }
    };
    if (row.status === "unavailable" && row.stage === "source_not_configured") {
      line.textContent = "No host pressure source is configured.";
      return;
    }
    if (label?.[0] === "unavailable" && row.status === "unavailable") showStage(label[1]);
    if (row.status === "stale") { expire(); return; }
    if (row.status !== "current" || !row.readings || typeof row.readings !== "object" || Array.isArray(row.readings)) return;
    const at = serverTime(row.last_observed_at);
    const expiry = serverTime(row.sample_expires_at);
    // The gateway sends the earlier of its wall and elapsed deadlines as
    // a relative budget during serialization. Wall timestamps alone could
    // overstate it after a gateway clock step. Charge the entire request.
    const lifetime = row.sample_remaining_ms;
    if (!Number.isSafeInteger(lifetime) || lifetime <= 0 || lifetime > 90000 ||
        !(at <= snapshotAt && expiry > snapshotAt && lifetime - requestElapsed() > 0)) { expire(); return; }
    const p = row.readings;
    line.textContent = `RAM available ${bytes(p.memoryAvailableBytes)} of ${bytes(p.memoryTotalBytes)}; ` +
      `unreclaimable slab ${bytes(p.slabUnreclaimableBytes)}; full pressure memory ${fullPressure(p, "memory")}; ` +
      `full pressure I/O ${fullPressure(p, "io")}; swap in ${swap(p.swapInPagesPerSecond)}, ` +
      `out ${swap(p.swapOutPagesPerSecond)}. Sample observed at ${new Date(at).toISOString()} (UTC).`;
    const remaining = lifetime - requestElapsed();
    if (!(remaining > 0)) { expire(); return; }
    if (label?.[0] === "current") showStage(label[1]);
    measurementExpiryChecks.push(() => { if (!(lifetime - requestElapsed() > 0)) expire(); });
    measurementTimers.push(setTimeout(expire, remaining));
  });
  byID("host-pressure").hidden = false;
}


// History is opt-in and uses only the authenticated snapshot's host labels.
let historyPanel;
let historyRequest;
function clearPressureHistory() {
  historyRequest?.abort();
  historyRequest = undefined;
  historyPanel?.remove();
  historyPanel = undefined;
}
const historyHostLabel = label => typeof label === "string" && /^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/.test(label);
const historyFields = [
  ["memoryAvailableBytes", "Available memory (MiB)", 1048576],
  ["memoryFullAvg10Hundredths", "Memory full pressure (%)", 100],
  ["ioFullAvg10Hundredths", "I/O full pressure (%)", 100],
];
const historyMarkers = ["hasPredecessor", "receiptGap", "bootChanged"];
const exactKeys = (object, names) => object !== null && typeof object === "object" &&
  Object.keys(object).length === names.length && names.every(name => Object.hasOwn(object, name));

function historyRows(data, host) {
  if (!exactKeys(data, ["version", "host", "points"]) || data.version !== 1 || data.host !== host ||
      !Array.isArray(data.points) || data.points.length > 120) throw new Error("Invalid history.");
  let previous = -Infinity;
  return data.points.map(point => {
    if (!exactKeys(point, ["observedAt", ...historyMarkers, ...historyFields.map(([key]) => key)]) ||
        typeof point.observedAt !== "string" ||
        !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(point.observedAt) ||
        historyMarkers.some(key => typeof point[key] !== "boolean")) throw new Error("Invalid history point.");
    const at = Date.parse(point.observedAt);
    if (!Number.isFinite(at) || at < previous) throw new Error("Invalid history timestamp.");
    previous = at;
    const readings = historyFields.map(([key, , divisor], index) => {
      const sample = point[key];
      if (!exactKeys(sample, ["available", "value"]) || typeof sample.available !== "boolean" ||
          !Number.isSafeInteger(sample.value) || sample.value < 0 ||
          (index !== 0 && sample.value > 10000)) throw new Error("Invalid history reading.");
      return sample.available ? String(sample.value / divisor) : "Unavailable";
    });
    const markers = [!point.hasPredecessor && "No prior reading in window", point.receiptGap && "Reporting gap",
      point.bootChanged && "Restart"].filter(Boolean);
    return [point.observedAt, ...readings, markers.join("; ") || "No break flagged"];
  });
}

// Called only after validation of the bounded v1 response. Compare the
// adjacent tail receipts, not the last two available values across a hole.
function pressureHistoryChange(data) {
  const none = "No comparable consecutive readings.";
  const before = data.points.at(-2), after = data.points.at(-1);
  if (!before || !after || !after.hasPredecessor || after.receiptGap || after.bootChanged ||
      !(Date.parse(after.observedAt) > Date.parse(before.observedAt))) return none;
  const signed = (n, scaled) => n === 0 ? "0" : (n > 0 ? "+" : "−") + scaled;
  const labels = ["Available memory", "Memory full pressure", "I/O full pressure"];
  const deltas = historyFields.flatMap(([key, , divisor], i) => {
    if (!before[key].available || !after[key].available) return [];
    const delta = after[key].value - before[key].value;
    const magnitude = Math.abs(delta) / divisor;
    const scaled = i === 0 && magnitude > 0 && magnitude < 0.01 ? "<0.01" : magnitude.toFixed(2);
    const unit = i === 0 ? "MiB" : "percentage points";
    return [labels[i] + " " + signed(delta, scaled) + " " + unit];
  });
  return deltas.length ? "Change since previous receipt: " + deltas.join("; ") + "." : none;
}

function observationChart(title, points, fixedMaximum) {
  const available = points.filter(point => Number.isFinite(point.at) && Number.isFinite(point.value) && point.value >= 0);
  if (!available.length) return textNode("p", `${title}: unavailable for this window.`);
  const first = Math.min(...available.map(point => point.at));
  const last = Math.max(...available.map(point => point.at));
  const figure = document.createElement("figure");
  figure.append(textNode("figcaption", `${title} · ${available.length} ${available.length === 1 ? "sample" : "samples"}`));
  const svgNode = (tag, attrs) => {
    const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [key, value] of Object.entries(attrs)) element.setAttribute(key, value);
    return element;
  };
  const svg = svgNode("svg", { viewBox: "0 0 600 124", width: "100%", height: "124", role: "img", "aria-label": title });
  const x = at => first === last ? 320 : 65 + 518 * (at - first) / (last - first);
  const y = (v, max) => 98 - 85 * v / max;
  const maximum = fixedMaximum ?? Math.max(1, ...available.map(point => point.value));
  const label = (text, x, y) => {
    const node = svgNode("text", { x, y, "font-size": "11", fill: "currentColor" });
    node.textContent = text;
    svg.append(node);
  };
  for (const step of [0, 0.5, 1]) {
    const mark = y(maximum * step, maximum);
    svg.append(svgNode("line", { x1: 65, x2: 583, y1: mark, y2: mark, stroke: "currentColor", opacity: "0.25" }));
    label((maximum * step).toLocaleString(undefined, { maximumFractionDigits: 1 }), 5, mark + 3);
  }
  for (const point of available) {
    const dot = svgNode("circle", { cx: x(point.at), cy: y(point.value, maximum), r: "2.8", fill: "currentColor" });
    const annotation = svgNode("title", {});
    annotation.textContent = `${new Date(point.at).toISOString()} · ${point.value.toLocaleString(undefined, { maximumFractionDigits: 2 })}`;
    dot.append(annotation);
    svg.append(dot);
  }
  const formattedTime = at => new Date(at).toISOString().slice(11, 19) + " UTC";
  label(formattedTime(first), 65, 117);
  if (first !== last) label(formattedTime(last), 510, 117);
  figure.append(svg);
  return figure;
}

function headroomHistory(source, snapshotAt) {
  if (!Array.isArray(source) || !source.length || source.length > 120 || !Number.isFinite(snapshotAt)) return null;
  const bounded = source.filter(sample => {
    const at = Date.parse(sample?.observed_at);
    return Number.isFinite(at) && at <= snapshotAt && at >= snapshotAt - 3600000;
  });
  if (!bounded.length) return null;
  const details = document.createElement("details");
  details.append(textNode("summary", "Whole-server history · last hour"));
  const nonnegativeNumber = n => Number.isSafeInteger(n) && n >= 0;
  const ratio = (available, total) => nonnegativeNumber(available) && nonnegativeNumber(total) && total > 0 && available <= total
    ? 100 * (total - available) / total : null;
  const charts = [
    ["CPU non-idle incl. wait and steal (%)", s => nonnegativeNumber(s.cpu_idle_basis_points) && s.cpu_idle_basis_points <= 10000 ? (10000 - s.cpu_idle_basis_points) / 100 : null, 100],
    ["Memory outside MemAvailable (%)", s => ratio(s.available_ram_mib, s.ram_mib), 100],
    ["Available memory (GiB)", s => nonnegativeNumber(s.available_ram_mib) ? s.available_ram_mib / 1024 : null],
    ["Available root filesystem space (GiB)", s => nonnegativeNumber(s.root_available_mib) ? s.root_available_mib / 1024 : null],
  ];
  for (const [title, metric, max] of charts) {
    const points = bounded.map(sample => ({ at: Date.parse(sample.observed_at), value: metric(sample) }));
    details.append(observationChart(title, points, max));
  }
  return details;
}

function renderPressureHistoryControl(observed, token, generation) {
  if (observed.host_pressure_history?.version !== 1) return;
  const labels = new Set();
  for (const rows of [observed.hosts, observed.host_pressure]) {
    if (Array.isArray(rows)) for (const row of rows) if (historyHostLabel(row?.host)) labels.add(row.host);
  }
  if (!labels.size) return;
  const section = document.createElement("section");
  section.append(textNode("h2", "Recorded host pressure"));
  const label = textNode("label", "Host ");
  const select = document.createElement("select");
  for (const name of labels) {
    const option = textNode("option", name);
    option.value = name;
    select.append(option);
  }
  label.append(select);
  const open = textNode("button", "Load recorded readings");
  open.type = "button";
  const status = textNode("p", "");
  status.setAttribute("role", "status");
  const results = document.createElement("div");
  results.style.overflowX = "auto";
  results.tabIndex = 0;
  results.hidden = true;
  results.setAttribute("role", "region");
  results.setAttribute("aria-label", "Recorded host pressure readings");
  const clear = () => {
    historyRequest?.abort();
    historyRequest = undefined;
    results.replaceChildren();
    results.hidden = true;
    status.textContent = "";
  };
  select.addEventListener("change", clear);
  open.addEventListener("click", async () => {
    clear();
    const host = select.value;
    if (!labels.has(host) || historyPanel !== section || generation !== authorizationGeneration) return;
    const request = new AbortController();
    historyRequest = request;
    const current = () => historyRequest === request && historyPanel === section &&
      select.value === host && generation === authorizationGeneration;
    status.textContent = "Loading recorded readings…";
    try {
      const response = await fetch("/admin/api/v1/observer/host-pressure-history?host=" + host, {
        headers: { Authorization: "Bearer " + token },
        cache: "no-store", redirect: "error", credentials: "omit", signal: AbortSignal.any([request.signal, AbortSignal.timeout(15000)]),
      });
      if (response.status === 401 && current()) {
        invalidateDashboardAuthorization("Dashboard token was not accepted.");
        return;
      }
      if (response.status !== 200) throw new Error("History unavailable.");
      const data = await response.json();
      const rows = historyRows(data, host);
      if (!current()) return;
      if (!rows.length) {
        status.textContent = "No recorded readings in this window.";
        return;
      }
      const table = document.createElement("table");
      const header = document.createElement("tr");
      for (const title of ["Receipt time (UTC)", ...historyFields.map(([, title]) => title), "Continuity"]) {
        const cell = textNode("th", title);
        cell.scope = "col";
        header.append(cell);
      }
      const thead = document.createElement("thead");
      thead.append(header);
      const tbody = document.createElement("tbody");
      for (const row of rows) {
        const line = document.createElement("tr");
        row.forEach((reading, index) => {
          const cell = textNode(index ? "td" : "th", reading);
          if (!index) cell.scope = "row";
          line.append(cell);
        });
        tbody.append(line);
      }
      table.append(textNode("caption", "Recorded host pressure: " + host), thead, tbody);
      results.replaceChildren(textNode("p", pressureHistoryChange(data)), table);
      for (const [key, title, divisor] of historyFields) {
        const points = data.points.map(point => ({
          at: Date.parse(point.observedAt), value: point[key].available ? point[key].value / divisor : null,
        }));
        results.append(observationChart(title, points));
      }
      results.hidden = false;
      status.textContent = "Recorded readings loaded.";
    } catch {
      if (current()) status.textContent = "Recorded readings are unavailable.";
    } finally {
      if (current()) historyRequest = undefined;
    }
  });
  section.append(label, open, status, results);
  byID("snapshot").append(section);
  historyPanel = section;
}

let refreshRequest;
function invalidateDashboardAuthorization(message) {
  refreshRequest?.abort();
  refreshRequest = undefined;
  byID("refresh").disabled = false;
  ++authorizationGeneration;
  clearMeasurementTimers();
  clearPressureHistory();
  clearHostPressure();
  autoRefreshSessionReady = false;
  byID("snapshot").hidden = true;
  byID("incus-reported-pools").hidden = true;
  for (const id of ["queue", "pools", "hosts", "headroom", "incus-pool-samples"]) byID(id).replaceChildren();
  byID("status").textContent = message;
}
byID("token").addEventListener("input", () => {
  invalidateDashboardAuthorization("Enter the dashboard token to load live data.");
});
setInterval(() => {
  checkMeasurementExpiry();
  if (autoRefreshSessionReady && !document.hidden && byID("auto").checked && !byID("refresh").disabled) byID("refresh").click();
}, 30000);
byID("refresh").addEventListener("click", async () => {
  const generation = authorizationGeneration;
  const token = byID("token").value.trim();
  if (!/^[a-f0-9]{64}$/.test(token)) {
    byID("status").textContent = "Enter the 64-character dashboard token.";
    return;
  }
  clearMeasurementTimers();
  clearPressureHistory();
  clearHostPressure();
  const request = refreshRequest = new AbortController();
  byID("refresh").disabled = true;
  byID("snapshot").hidden = true;
  byID("status").textContent = "Loading current observations…";
  try {
    const requestTick = performance.now();
    const requestWall = Date.now();
    let lastWall = requestWall;
    let clockFault = false;
    const requestElapsed = () => {
      const ticks = performance.now() - requestTick;
      const wallNow = Date.now();
      const wall = wallNow - requestWall;
      // Monotonic clocks can pause during system sleep. Wall time is used
      // only as an elapsed-time upper bound, never compared to server time.
      clockFault ||= !Number.isFinite(wall) || wallNow < lastWall ||
        !Number.isFinite(ticks) || ticks < 0;
      lastWall = wallNow;
      return clockFault ? Infinity : Math.max(ticks, wall);
    };
    const result = await fetch("/admin/api/v1/observer", {
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(15000)]),
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
      redirect: "error",
      credentials: "omit",
    });
    if (generation !== authorizationGeneration) return;
    if (result.status === 401 || result.status === 403) {
      autoRefreshSessionReady = false;
      throw new Error("Dashboard token was not accepted.");
    }
    if (result.status !== 200 && result.status !== 503) throw new Error("Observation is unavailable. Try again.");
    const observed = await result.json();
    if (generation !== authorizationGeneration) return;
    if (observed.mode !== "observation_only") throw new Error("Unexpected observation response.");
    byID("status").textContent = `Observed at ${new Date(observed.observed_at).toLocaleString()}.`;
    byID("pools").replaceChildren();
    byID("hosts").replaceChildren();
    const queue = byID("queue");
    const jobs = observed.stock?.jobs;
    if (!observed.stock) {
      queue.textContent = "GARM data is unavailable.";
    } else if (!Array.isArray(jobs)) {
      queue.textContent = "GARM queue data is unavailable in this snapshot.";
    } else {
      let withoutMatch = 0;
      let unknown = 0;
      const poolID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
      for (const job of jobs) {
        const candidates = job?.candidate_pool_ids;
        if (!Array.isArray(candidates) || candidates.some(id => typeof id !== "string" || !poolID.test(id))) {
          unknown++;
        } else if (candidates.length === 0) {
          withoutMatch++;
        }
      }
      const messages = [`${jobs.length} queued jobs reported by GARM. This feed does not prove webhook completeness.`];
      if (withoutMatch > 0) {
        messages.push(`No enabled repository pool in this observation scope matched all reported labels for ${withoutMatch} of these jobs. This does not check other routes or runner availability.`);
      }
      if (unknown > 0) messages.push(`Pool match data was unavailable for ${unknown} of these jobs.`);
      queue.textContent = messages.join(" ");
    }
    for (const p of observed.stock?.supply ?? []) {
      const row = document.createElement("tr");
      for (const cell of [p.pool_id, p.idle, p.creating, p.busy, p.other]) row.append(textNode("td", cell));
      byID("pools").append(row);
    }
    byID("headroom").replaceChildren();
    for (const row of observed.whole_hosts ?? []) {
      const s = row.sample;
      const at = row.last_observed_at ? new Date(row.last_observed_at).toLocaleString() : "never";
      // The server derives sample_expires_at using the same clock as
      // observed_at. Local wall-clock skew must not extend this lease.
      const lifetime = Math.min(90000, Date.parse(row.sample_expires_at) - Date.parse(observed.observed_at));
      const remaining = lifetime - requestElapsed();
      const hasSample = s && ["observed", "partial"].includes(row.status);
      const usable = hasSample && remaining > 0;
      const state = hasSample && !usable ? "stale" : row.status;
      const details = usable ? `CPU idle ${value(s.cpu_idle_basis_points, "%", 100)} (non-idle incl. wait/steal: ${value(s.cpu_idle_basis_points == null ? null : 10000 - s.cpu_idle_basis_points, "%", 100)}); RAM available ${value(s.available_ram_mib, "MiB")} of ${value(s.ram_mib, "MiB")}; / available ${value(s.root_available_mib, "MiB")} of ${value(s.root_disk_mib, "MiB")}.` : "No current measurement.";
      const prefix = `${row.host}: ${state}. Last observation: ${at}. `;
      const paragraph = textNode("p", prefix + details);
      // Display expiry is independent of the browser's refresh preference.
      if (usable) {
        const expire = () => {
          paragraph.textContent = `${row.host}: stale. Last observation: ${at}. No current measurement.`;
        };
        measurementExpiryChecks.push(() => { if (requestElapsed() >= lifetime) expire(); });
        measurementTimers.push(setTimeout(expire, remaining));
      }
      byID("headroom").append(paragraph);
      const history = headroomHistory(row.history, Date.parse(observed.observed_at));
      if (history) byID("headroom").append(history);
    }
    if (!observed.whole_hosts?.length) byID("headroom").append(textNode("p", "No whole-server source configured."));
    const reported = observed.incus_reported_pools ?? [];
    const samples = byID("incus-pool-samples");
    samples.replaceChildren();
    byID("incus-reported-pools").hidden = !reported.length;
    for (const row of reported) {
      const prefix = `${row.source} · ${row.pool}: `;
      const unavailable = prefix + "Incus usage is not currently observed.";
      const line = textNode("p", unavailable);
      const sample = row.sample;
      const snapshotAt = Date.parse(observed.observed_at);
      const at = Date.parse(sample?.observed_at), expires = Date.parse(sample?.expires_at);
      // Both timestamps are from the gateway. Browser wall skew cannot
      // decide freshness; subtract conservative elapsed time since request.
      const lifetime = Math.min(90000, expires - snapshotAt);
      const remaining = lifetime - requestElapsed();
      const count = n => typeof n === "string" && /^(?:0|[1-9]\d{0,19})$/.test(n);
      if (row.status === "observed" && at <= snapshotAt && remaining > 0 &&
          count(sample.total_bytes) && count(sample.used_bytes)) {
        const total = BigInt(sample.total_bytes), used = BigInt(sample.used_bytes);
        if (total > 0n && total <= 18446744073709551615n && used <= total) {
          line.textContent = prefix + `${used.toLocaleString()} of ${total.toLocaleString()} bytes used, observed ${new Date(at).toLocaleString()}.`;
          const expire = () => { line.textContent = unavailable; };
          measurementExpiryChecks.push(() => { if (requestElapsed() >= lifetime) expire(); });
          measurementTimers.push(setTimeout(expire, remaining));
        }
      }
      samples.append(line);
    }
    for (const host of observed.hosts ?? []) {
      byID("hosts").append(textNode("h3", host.host));
      if (host.status !== "running_guest_telemetry_only" || !host.guests?.length) {
        byID("hosts").append(textNode("p", host.status === "unavailable" ? "Telemetry unavailable." : "No guest telemetry observed."));
        continue;
      }
      const list = document.createElement("ul");
      for (const g of host.guests) list.append(textNode("li", `${g.name}: CPU ${value(g.cpu_used_seconds, "s")}; memory ${value(g.memory_used_bytes, "MiB", 1048576)}`));
      byID("hosts").append(list);
    }
    if (!observed.hosts?.length) byID("hosts").append(textNode("p", "No Incus telemetry source configured."));
    renderHostPressure(observed, requestElapsed);
    if (result.status === 200) renderPressureHistoryControl(observed, token, generation);
    autoRefreshSessionReady = true;
    byID("snapshot").hidden = false;
  } catch (error) {
    if (generation !== authorizationGeneration) return;
    clearHostPressure();
    clearPressureHistory();
    byID("status").textContent = error instanceof Error ? error.message : "Observation is unavailable.";
  } finally {
    if (refreshRequest === request) {
      refreshRequest = undefined;
      byID("refresh").disabled = false;
    }
  }
});

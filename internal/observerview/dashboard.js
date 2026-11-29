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

let loaded = false;
let authorizationGeneration = 0;
let measurementTimers = [];
function clearMeasurementTimers() { for (const timer of measurementTimers) clearTimeout(timer); measurementTimers = []; }

byID("token").addEventListener("input", () => { ++authorizationGeneration; clearMeasurementTimers(); loaded = false; byID("snapshot").hidden = true; byID("status").textContent = "Enter the dashboard token to load live data."; });
setInterval(() => {
  if (loaded && !document.hidden && byID("auto").checked && !byID("refresh").disabled) byID("refresh").click();
}, 30000);
byID("refresh").addEventListener("click", async () => {
  const generation = authorizationGeneration;
  const token = byID("token").value.trim();
  if (!/^[a-f0-9]{64}$/.test(token)) {
    byID("status").textContent = "Enter the 64-character dashboard token.";
    return;
  }
  clearMeasurementTimers();
  byID("refresh").disabled = true;
  byID("snapshot").hidden = true;
  byID("status").textContent = "Loading current observations…";
  try {
    const result = await fetch("/admin/api/v1/observer", {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
      redirect: "error",
      credentials: "omit",
    });
    if (result.status === 401) throw new Error("Dashboard token was not accepted.");
    if (result.status !== 200 && result.status !== 503) throw new Error("Observation is unavailable. Try again.");
    const observed = await result.json();
    if (generation !== authorizationGeneration) return;
    if (observed.mode !== "observation_only") throw new Error("Unexpected observation response.");
    byID("status").textContent = `Observed at ${new Date(observed.observed_at).toLocaleString()}.`;
    byID("pools").replaceChildren();
    byID("hosts").replaceChildren();
    byID("queue").textContent = observed.stock
      ? `${observed.stock.jobs?.length ?? 0} queued jobs reported by GARM. This feed does not prove webhook completeness.`
      : "GARM data is unavailable.";
    for (const p of observed.stock?.supply ?? []) {
      const row = document.createElement("tr");
      for (const cell of [p.pool_id, p.idle, p.creating, p.busy, p.other]) row.append(textNode("td", cell));
      byID("pools").append(row);
    }
    byID("headroom").replaceChildren();
    for (const row of observed.whole_hosts ?? []) {
      const s = row.sample;
      const at = row.last_observed_at ? new Date(row.last_observed_at).toLocaleString() : "never";
      const now = Date.now();
      const hostExpires = Date.parse(row.sample_expires_at);
      const hasSample = s && ["observed", "partial"].includes(row.status);
      const usable = hasSample && now < hostExpires;
      const state = hasSample && !usable ? "stale" : row.status;
      const details = usable ? `CPU idle ${value(s.cpu_idle_basis_points, "%", 100)} (non-idle incl. wait/steal: ${value(s.cpu_idle_basis_points == null ? null : 10000 - s.cpu_idle_basis_points, "%", 100)}); RAM available ${value(s.available_ram_mib, "MiB")} of ${value(s.ram_mib, "MiB")}; / available ${value(s.root_available_mib, "MiB")} of ${value(s.root_disk_mib, "MiB")}.` : "No current measurement.";
      const disk = row.runner_pool;
      const expired = "Runner storage pool: unavailable (no current verified reading).";
      const failure = row.runner_storage_status === "unavailable_unbound_pool" || !row.runner_storage_status
        ? "Runner storage pool: unavailable (no verified pool binding)." : expired;
      const prefix = `${row.host}: ${state}. Last observation: ${at}. ${details} `;
      const paragraph = textNode("p", prefix + failure);
      // The response is a snapshot, not a lease on indefinitely displaying
      // the reading. Expire it even with automatic network refresh disabled.
      const timestamp = Date.parse(disk?.observed_at);
      const expires = Date.parse(disk?.expires_at);
      // Expire the OS measurements even if automatic refresh is disabled.
      // A pool reading also depends on that OS observation's boot identity.
      const expireHost = () => { paragraph.textContent = `${row.host}: stale. Last observation: ${at}. No current measurement. ${failure}`; };
      if (usable) measurementTimers.push(setTimeout(expireHost, Math.min(hostExpires - now, 2147483647)));
      const count = n => typeof n === "string" && /^(?:0|[1-9]\d{0,18})$/.test(n);
      if (row.runner_storage_status === "observed" && usable && disk && typeof disk.name === "string" &&
          timestamp <= now && now < expires && count(disk.total_bytes) && count(disk.available_bytes)) {
        const total = BigInt(disk.total_bytes), available = BigInt(disk.available_bytes);
        if (total > 0n && available <= total) {
          paragraph.textContent = prefix + `Runner storage pool ${disk.name}: ${available.toLocaleString()} of ${total.toLocaleString()} bytes available, measured ${new Date(timestamp).toLocaleString()}.`;
          if (expires < hostExpires) measurementTimers.push(setTimeout(() => {
            if (Date.now() >= hostExpires) expireHost();
            else paragraph.textContent = prefix + expired;
          }, Math.min(expires - now, 2147483647)));
        }
      }
      byID("headroom").append(paragraph);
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
      const now = Date.now(), at = Date.parse(sample?.observed_at), expires = Date.parse(sample?.expires_at);
      const count = n => typeof n === "string" && /^(?:0|[1-9]\d{0,19})$/.test(n);
      if (row.status === "observed" && at <= now && now < expires &&
          count(sample.total_bytes) && count(sample.used_bytes)) {
        const total = BigInt(sample.total_bytes), used = BigInt(sample.used_bytes);
        if (total > 0n && total <= 18446744073709551615n && used <= total) {
          line.textContent = prefix + `${used.toLocaleString()} of ${total.toLocaleString()} bytes used, observed ${new Date(at).toLocaleString()}.`;
          measurementTimers.push(setTimeout(() => { line.textContent = unavailable; }, Math.min(expires - now, 2147483647)));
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
    loaded = true;
    byID("snapshot").hidden = false;
  } catch (error) {
    if (generation !== authorizationGeneration) return;
    loaded = false;
    byID("status").textContent = error instanceof Error ? error.message : "Observation is unavailable.";
  } finally {
    byID("refresh").disabled = false;
  }
});

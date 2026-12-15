import React, { useEffect, useState } from "react";
import { UsageChart } from "./usage-chart.jsx";
import {downloadHistory} from "./comparisons.js";
import { serverHistoryExport, sampledSlots, metricInteger as value, runnerKeys } from "./fleet-observation-client.js";
const osTime = row => new Date(row.os.observed_unix_ms).toISOString();
const divided = (reading, divisor) => value(reading) ? reading / divisor : undefined;
const inversePercent = (available, total) => value(available) && value(total) && total > 0 && available <= total ? 100 * (1 - available / total) : undefined;

const osMetrics = [
  ["preferred","Preferred CPU target","%",m=>divided(m.cpu_counters?.runtime?.preferred_bp,100)],
  ["rolling","Most consumed window · average","%",m=>divided(m.cpu_counters?.runtime?.average_bp,100)],
  ["rollingLimit","Most consumed window · limit","%",m=>divided(m.cpu_counters?.runtime?.limit_bp,100)],
  ["window","Most consumed window · duration","minutes",m=>divided(m.cpu_counters?.runtime?.window_minutes,1)],
  ["executing","CPU executing","%",m=>divided(m.cpu_counters?.executing_bp,100)],
  ...[["managed_millis","Managed CPU"],["other_millis","Other accounted CPU"],["applied_millis","Runner quota readback"],["ceiling_millis","Runner CPU ceiling"],["throttled_us","Aggregate throttle delta"]].map(([key,label])=>[key,label,key==="throttled_us"?"seconds":"millicores",m=>divided(m.cpu_counters?.runtime?.[key],key==="throttled_us"?1e6:1)]),
  ["cpu", "CPU non-idle", "%", m => divided(m.cpu_nonidle_bp, 100)],
  ["load1", "Load average (1 minute)", "tasks", m => divided(m.load_1_milli, 1000)],
  ["load5", "Load average (5 minutes)", "tasks", m => divided(m.load_5_milli, 1000)],
  ["load15", "Load average (15 minutes)", "tasks", m => divided(m.load_15_milli, 1000)],
  ["memory", "Memory outside MemAvailable", "%", m => inversePercent(m.available_ram_kib, m.ram_kib)],
  ["memoryAvailable", "Available memory", "GiB", m => divided(m.available_ram_kib, 1024 ** 2)],
  ["storage", "Root space in use or reserved", "%", m => inversePercent(m.available_root_kib, m.root_kib)],
  ["storageAvailable", "Available root space", "GiB", m => divided(m.available_root_kib, 1024 ** 2)],
  ["ioPressure", "I/O stall time (10-second average)", "%", m => divided(m.io_some_avg10_bp, 100)],
  ["memoryPressure", "Memory stall time (10-second average)", "%", m => divided(m.memory_some_avg10_bp, 100)],
  ["read", "Root block reads", "MiB/s", m => divided(m.root_read_bytes_per_second, 1024 ** 2)],
  ["write", "Root block writes", "MiB/s", m => divided(m.root_write_bytes_per_second, 1024 ** 2)],
];
const runnerMetrics = [
  ...runnerKeys.map(key => [key, key[0].toUpperCase() + key.slice(1), "slots", r => r[key]]),
  ["reservedCPU", "Reserved CPU", "millicores", (_, row) => row.charged?.cpu_millis],
  ["reservedRAM", "Reserved RAM", "MiB", (_, row) => row.charged?.ram_mib],
  ["reservedDisk", "Reserved storage", "MiB", (_, row) => row.charged?.disk_mib],
];

function MetricHistory({ samples, metrics, dimension, setDimension, os = false, historical }) {
  const selected = metrics.find(row => row[0] === dimension);
  const [key, label, unit, measure] = selected;
  const source = os ? "Signed Linux OS observation" : "Controller ledger";
  const entries = samples.filter(row => os ? row.os : row.runner_states);
  const points = entries.flatMap(row => {
    const amount = measure(os ? row.os : row.runner_states, row);
    return amount === undefined ? [] : [{ sampled_at: os ? osTime(row) : row.runner_observed_at, source, value: amount }];
  });
  const last = points.at(-1);
  const latestSourceAt = entries.length ? (os ? osTime(entries.at(-1)) : entries.at(-1).runner_observed_at) : undefined;
  const current = !historical && entries.at(-1) === samples.at(-1) && last?.sampled_at === latestSourceAt &&
    Date.parse(latestSourceAt) <= Date.now() && Date.now() - Date.parse(latestSourceAt) < 180_000;
  return <section aria-label={os ? "Whole-server observation history" : "Recorded runner history"}>
    <h4>{os ? "Whole-server measurements" : "Recorded runner history"}</h4>
    <label>{os ? "Server metric" : "Runner state"} <select value={key} onChange={event => setDimension(event.target.value)}>
      {metrics.map(([id, name, units]) => <option key={id} value={id}>{name} · {units}</option>)}
    </select></label>
    {last ? <p><strong>{last.value.toLocaleString(undefined, { maximumFractionDigits: 2 })} {unit}</strong> · {current ? "Recent" : "Historical"} · <time dateTime={last.sampled_at}>{new Date(last.sampled_at).toLocaleString()}</time> · {points.length} of {entries.length} observations report this metric</p>
      : <p className="muted">No observations report {label.toLowerCase()} in this window.</p>}
    {points.length > 0 && <div className="chart"><UsageChart samples={points} dimension="value" label={label} unit={unit} /></div>}
  </section>;
}

export function FleetObservationPanel({ host, readHistory }) {
  const [open, setOpen] = useState(false);
  const [samples, setSamples] = useState(null);
  const [issue, setIssue] = useState("");
  const [day, setDay] = useState("");
  const [hour, setHour] = useState("");
  const [reload, setReload] = useState(0);
  const [osMetric, setOSMetric] = useState("cpu");
  const [runnerMetric, setRunnerMetric] = useState("active");
  const [, tick] = useState(0);
  useEffect(() => {
    if (!open) return;
    const refreshClock = setInterval(() => tick(n => n + 1), 30_000);
    return () => clearInterval(refreshClock);
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    setSamples(null);
    setIssue("");
    const bounds = day ? { since: `${day}T${hour || "00"}:00:00Z`, until: `${day}T${hour || "23"}:59:59.999Z` } : {};
    readHistory(host, { ...bounds, limit: 500, signal: controller.signal }).then(points => {
      if (!controller.signal.aborted) setSamples(points);
    }).catch(() => {
      if (!controller.signal.aborted) setIssue("Server history is unavailable. Refresh observations to retry.");
    });
    return () => controller.abort();
  }, [host, readHistory, open, day, hour, reload]);
  const now = new Date();
  const slots = sampledSlots(samples || []);
  const busy = slots.active + slots.idle;
  return <details className="fleet-observation-panel" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Whole-server and runner history</summary>
    <p className="muted">Whole-server readings use the signed Linux observation. CPU non-idle includes I/O wait and steal. Throughput covers the matched root block device. Linux pressure reports the percentage of time at least one task stalled on the selected resource. Runner states and reserved CPU, RAM and storage come from the same ledger observation.</p>
    <div className="usage-history-controls">
      <label>Observation date (UTC) <input type="date" value={day} min={new Date(now.getTime() - 7 * 86_400_000).toISOString().slice(0, 10)} max={now.toISOString().slice(0, 10)}
        onChange={event => { setDay(event.target.value); setHour(""); }} /></label>
      {day && <label>Observation hour (UTC) <select value={hour} onChange={event => setHour(event.target.value)}>
        <option value="">All day</option>
        {Array.from({ length: 24 }, (_, index) => String(index).padStart(2, "0")).map(h => <option key={h} value={h}>{h}:00</option>)}
      </select></label>}
      {day && <button className="quiet" type="button" onClick={() => { setDay(""); setHour(""); }}>Show latest observations</button>}
      <button className="quiet" type="button" onClick={() => setReload(n => n + 1)}>Refresh observations</button>
    </div>
    {issue ? <p role="status" className="error">{issue}</p> : open && samples === null ? <p role="status">Loading server observations…</p> : null}
    {samples?.length === 0 && <p className="empty">No server observations were recorded in this window.</p>}
    {samples?.length > 0 && <>
      {samples.length === 500 && <p className="muted">Showing the latest 500 observations. Choose a UTC hour for a narrower window.</p>}
      <MetricHistory samples={samples} metrics={osMetrics} dimension={osMetric} setDimension={setOSMetric} os historical={Boolean(day)} />
      {slots.duration ? <p>Estimated slot-minutes over {(slots.duration/60000).toFixed(1)} sampled minutes · {slots.active.toFixed(1)} active · {slots.idle.toFixed(1)} idle · {slots.provisioning.toFixed(1)} provisioning.
        {busy > 0 && " Active share of active plus idle time "+(100*slots.active/busy).toFixed(1)+"%."}
        <small> Interpolated between consecutive fresh readings up to three minutes apart. Individual job and runner durations are unknown.</small></p>
        : <p>Slot time unavailable. Two adjacent fresh runner observations are required.</p>}
      <button type="button" className="quiet" onClick={()=>downloadHistory("server-history.json",
        serverHistoryExport(samples))}>
        Export server window (JSON)</button>
      <MetricHistory samples={samples} metrics={runnerMetrics} dimension={runnerMetric} setDimension={setRunnerMetric} historical={Boolean(day)} />
    </>}
  </details>;
}

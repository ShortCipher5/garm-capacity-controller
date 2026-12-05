import React from "react";
import { hostPressureSeries } from "./host-pressure-history-series.mjs";

const labels = {
  memory: ["Available memory", "MiB", 2 ** 20],
  memoryPressure: ["Memory full pressure (10s average)", "%", 1],
  ioPressure: ["I/O full pressure (10s average)", "%", 1],
};

// Standalone presentation only: never fetches, polls, or selects a host.
export function HostPressureHistory({ points = [] }) {
  const series = hostPressureSeries(points);
  const times = series.flatMap(({ segments }) =>
    segments.flatMap((segment) => segment.map(({ time }) => time)));
  if (!times.length) return <p>No recorded host pressure measurements in this window.</p>;
  const earliest = Math.min(...times);
  const latest = Math.max(...times);
  const x = (time) => earliest === latest ? 160 : 8 + (time - earliest) * 304 / (latest - earliest);
  return <section aria-label="Recorded host pressure history">
    <p>Receipt times (UTC). Lines break at missing readings, reporting gaps, and restarts.</p>
    <p>{new Date(earliest).toISOString()} to {new Date(latest).toISOString()}</p>
    {series.map(({ id, segments }) => {
      const [label, unit, scale] = labels[id];
      const samples = segments.flat();
      const max = id === "memory" ? Math.max(1, ...samples.map(({ value }) => value)) : 100;
      const y = (value) => 92 - value * 84 / max;
      return <figure key={id}>
        <figcaption>{label} ({unit})</figcaption>
        {!samples.length ? <p>No readings in this window.</p> :
          <svg role="img" aria-label={label + " over recorded receipt times; 0 to " + (max / scale).toPrecision(3) + " " + unit}
            viewBox="0 0 320 100" width="100%" height="100">
            {segments.map((segment) => <g key={segment[0].time}>
              {segment.length > 1 && <polyline fill="none" stroke="currentColor"
                points={segment.map(({ time, value }) => x(time) + "," + y(value)).join(" ")} />}
              {segment.map(({ time, value }) => <circle key={time} cx={x(time)} cy={y(value)} r="2.5" fill="currentColor">
                <title>{new Date(time).toISOString() + " · " + (value / scale).toPrecision(3) + " " + unit}</title>
              </circle>)}
            </g>)}
          </svg>}
      </figure>;
    })}
  </section>;
}

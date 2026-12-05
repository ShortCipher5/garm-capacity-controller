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
  const bySeries = series.map(({ segments }) =>
    new Map(segments.flat().map(({ time, value }) => [time, value])));
  const rows = new Map();
  for (const point of points) {
    const time = typeof point.observedAt === "string" ? Date.parse(point.observedAt) : NaN;
    if (Number.isFinite(time) && !rows.has(time)) rows.set(time, point);
  }
  return <section aria-label="Recorded host pressure history">
    <p>Receipt times (UTC). Lines break at missing readings, reporting gaps, and restarts.</p>
    <p>{new Date(earliest).toISOString()} to {new Date(latest).toISOString()}</p>
    <details>
      <summary>View recorded readings</summary>
      <div role="region" aria-label="Scrollable recorded readings" tabIndex={0} style={{ overflowX: "auto" }}>
        <table>
          <caption>Recorded host pressure by receipt time</caption>
          <thead><tr>
            <th scope="col">Receipt time (UTC)</th>
            {series.map(({ id }) => <th scope="col" key={id}>{labels[id][0]} ({labels[id][1]})</th>)}
            <th scope="col">Continuity</th>
          </tr></thead>
          <tbody>{Array.from(rows).map(([time, point]) => {
            const continuity = [
              point.hasPredecessor !== true && "No prior reading in this window",
              point.receiptGap && "Reporting gap",
              point.bootChanged && "Restart",
            ].filter(Boolean).join("; ");
            return <tr key={time}>
              <th scope="row"><time dateTime={new Date(time).toISOString()}>{new Date(time).toISOString()}</time></th>
              {series.map(({ id }, index) => {
                const value = bySeries[index].get(time);
                return <td key={id}>{value === undefined ? "Unavailable" : (value / labels[id][2]).toPrecision(3)}</td>;
              })}
              <td>{continuity || "No break flagged"}</td>
            </tr>;
          })}</tbody>
        </table>
      </div>
    </details>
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

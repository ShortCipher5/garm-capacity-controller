import React, { useId } from 'react';
import { formatHostPressure } from './host-pressure.js';

/** @type {[string, string[]][]} */
const groups = [
  ['Host memory', ['memoryAvailableBytes', 'memoryTotalBytes', 'slabUnreclaimableBytes']],
  ['Memory pressure', ['memoryFullAvg10Hundredths', 'memoryFullAvg60Hundredths', 'memoryFullAvg300Hundredths']],
  ['I/O pressure', ['ioFullAvg10Hundredths', 'ioFullAvg60Hundredths', 'ioFullAvg300Hundredths']],
  ['Swap activity', ['swapInPagesPerSecond', 'swapOutPagesPerSecond']],
];

const statusCopy = {
  current: 'Current host measurements.',
  stale: 'Host pressure reading is stale. No current measurement.',
  unavailable: 'Host pressure measurements are unavailable.',
};

/** Renders an already-normalized display view; no fetching or freshness decisions. */
export function HostPressureCard({ view }) {
  const id = useId();
  const { status, rows } = formatHostPressure(view);
  const byKey = new Map(rows.map(row => [row.key, row]));
  const title = id + '-title';
  const scope = id + '-scope';
  const full = id + '-full';

  return (
    <section className="card" aria-labelledby={title} aria-describedby={scope}>
      <h3 id={title}>Host pressure</h3>
      <p id={scope}>Operating-system diagnostics only. These readings do not show runner usage, available storage or permission to place work.</p>
      <p role="status">{statusCopy[status]}</p>
      <p id={full}>
        “Full” pressure is the share of time all non-idle tasks were stalled waiting for memory or I/O.
        It is not resource utilization. A zero full-pressure reading means no simultaneous stall
        was visible at the reported precision; it does not rule out partial stalls affecting
        some tasks. This view does not report partial pressure.
      </p>
      {groups.map(([label, keys], i) => {
        const heading = id + '-group-' + i;
        return (
          <div key={label}>
            <h4 id={heading}>{label}</h4>
            <dl aria-labelledby={heading} aria-describedby={i === 1 || i === 2 ? full : undefined}>
              {keys.map(key => {
                const row = byKey.get(key);
                return (
                  <React.Fragment key={key}>
                    <dt>{row.label}</dt>
                    <dd>{row.value}</dd>
                  </React.Fragment>
                );
              })}
            </dl>
          </div>
        );
      })}
    </section>
  );
}

const decimal = new Intl.NumberFormat('en-US', { maximumFractionDigits: 2 });
const integer = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 });
const gib = 1024 ** 3;
const missing = 'Not reported';

const psi = n => Number.isSafeInteger(n) && n >= 0 && n <= 10000
  ? (n / 100).toFixed(2) + ' %' : null;

function bytes(n) {
  if (!Number.isSafeInteger(n) || n < 0) return null;
  if (n < gib / 100) return integer.format(n) + ' B';
  return decimal.format(n / gib) + ' GiB';
}

function pagesPerSecond(n) {
  if (!Number.isFinite(n) || n < 0 || n > Number.MAX_SAFE_INTEGER) return null;
  if (n > 0 && n < 0.01) return '<0.01 pages/s';
  return decimal.format(n === 0 ? 0 : n) + ' pages/s';
}

/** @type {Array<[string, string, (value: number) => string | null]>} */
const metrics = [
  ['memoryAvailableBytes', 'RAM available', bytes],
  ['memoryTotalBytes', 'Total RAM', bytes],
  ['slabUnreclaimableBytes', 'Unreclaimable slab', bytes],
  ['memoryFullAvg10Hundredths', 'Full memory stall (10s)', psi],
  ['memoryFullAvg60Hundredths', 'Full memory stall (60s)', psi],
  ['memoryFullAvg300Hundredths', 'Full memory stall (300s)', psi],
  ['ioFullAvg10Hundredths', 'Full I/O stall (10s)', psi],
  ['ioFullAvg60Hundredths', 'Full I/O stall (60s)', psi],
  ['ioFullAvg300Hundredths', 'Full I/O stall (300s)', psi],
  ['swapInPagesPerSecond', 'Swap in', pagesPerSecond],
  ['swapOutPagesPerSecond', 'Swap out', pagesPerSecond],
];

/**
 * Format a normalized display view only. A caller must already resolve
 * freshness and approval, passing current readings or a stale/unavailable
 * state. This helper does not examine clocks, fetch observations, produce
 * a rate from counters, or interpret pressure as a placement decision.
 */
export function formatHostPressure(view) {
  const state = view?.status;
  const status = state === 'current' || state === 'stale' ? state : 'unavailable';
  const placeholder = status === 'current' ? missing
    : status === 'stale' ? 'No current measurement' : 'Unavailable';
  const readings = status === 'current' ? view.readings : null;
  const rows = metrics.map(([key, label, format]) => ({
    key,
    label,
    value: (readings && Object.hasOwn(readings, key) ? format(readings[key]) : null) ?? placeholder,
  }));
  return { status, rows };
}

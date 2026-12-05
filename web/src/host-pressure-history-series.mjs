// Input is an offline presentation model, not a network response.
const fields = [
  ["memory", "memoryAvailableBytes", 1],
  ["memoryPressure", "memoryFullAvg10Hundredths", 100],
  ["ioPressure", "ioFullAvg10Hundredths", 100],
];

export function hostPressureSeries(points) {
  return fields.map(([id, field, divisor]) => {
    const segments = [];
    let segment;
    let previousTime = -Infinity;
    for (const point of points) {
      const time = typeof point.observedAt === "string" ? Date.parse(point.observedAt) : NaN;
      const sample = point[field];
      if (point.hasPredecessor !== true || point.receiptGap || point.bootChanged) segment = undefined;
      if (!Number.isFinite(time) || time <= previousTime) {
        segment = undefined;
        continue;
      }
      previousTime = time;
      if (sample?.available !== true || !Number.isSafeInteger(sample.value) || sample.value < 0 ||
          (divisor === 100 && sample.value > 10000)) {
        segment = undefined;
        continue;
      }
      if (!segment) segments.push(segment = []);
      segment.push({ time, value: sample.value / divisor });
    }
    return { id, segments };
  });
}

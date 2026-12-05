import assert from "node:assert/strict";
import test from "node:test";
import { hostPressureSeries } from "./host-pressure-history-series.mjs";

const measurement = (value) => ({ available: true, value });
const point = (second, overrides = {}) => ({
  observedAt: new Date(second * 1000).toISOString(),
  hasPredecessor: true,
  memoryAvailableBytes: measurement(1),
  memoryFullAvg10Hundredths: measurement(250),
  ioFullAvg10Hundredths: measurement(500),
  ...overrides,
});
const values = (series) => series.segments.map((segment) => segment.map(({ value }) => value));

test("missing data splits only its series and zero remains real", () => {
  const [memory, pressure, io] = hostPressureSeries([
    point(1, { hasPredecessor: false, memoryAvailableBytes: measurement(0) }),
    point(2, { memoryAvailableBytes: { available: false, value: 0 } }),
    point(3),
  ]);
  assert.deepEqual(values(memory), [[0], [1]]);
  assert.deepEqual(values(pressure), [[2.5, 2.5, 2.5]]);
  assert.deepEqual(values(io), [[5, 5, 5]]);
});

test("restarts, gaps and absent predecessors break every series", () => {
  const series = hostPressureSeries([
    point(1, { hasPredecessor: false }), point(2),
    point(3, { bootChanged: true }), point(4, { receiptGap: true }),
    point(5, { hasPredecessor: false }),
  ]);
  for (const { segments } of series) assert.deepEqual(segments.map((s) => s.length), [2, 1, 1, 1]);
});

test("invalid receipts never bridge samples; empty windows have no segments", () => {
  assert.ok(hostPressureSeries([]).every(({ segments }) => !segments.length));
  const [memory] = hostPressureSeries([point(1), point(2, { observedAt: "bad" }), point(3)]);
  assert.deepEqual(values(memory), [[1], [1]]);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { formatHostPressure } from './host-pressure.js';

const values = rows => Object.fromEntries(rows.map(({ key, value }) => [key, value]));

test('formats each current host pressure window and labels actual zero separately from missing', () => {
  const { status, rows } = formatHostPressure({
    status: 'current',
    readings: {
      memoryAvailableBytes: 0,
      memoryTotalBytes: 8 * 1024 ** 3,
      slabUnreclaimableBytes: 6 * 1024 ** 3 + 512 * 1024 ** 2,
      memoryFullAvg10Hundredths: 0,
      memoryFullAvg60Hundredths: 1250,
      memoryFullAvg300Hundredths: 10000,
      ioFullAvg10Hundredths: 1,
      ioFullAvg60Hundredths: null,
      ioFullAvg300Hundredths: 555,
      swapInPagesPerSecond: 0,
      swapOutPagesPerSecond: 320.125,
    },
  });
  assert.equal(status, 'current');
  assert.deepEqual(values(rows), {
    memoryAvailableBytes: '0 B',
    memoryTotalBytes: '8 GiB',
    slabUnreclaimableBytes: '6.5 GiB',
    memoryFullAvg10Hundredths: '0.00 %',
    memoryFullAvg60Hundredths: '12.50 %',
    memoryFullAvg300Hundredths: '100.00 %',
    ioFullAvg10Hundredths: '0.01 %',
    ioFullAvg60Hundredths: 'Not reported',
    ioFullAvg300Hundredths: '5.55 %',
    swapInPagesPerSecond: '0 pages/s',
    swapOutPagesPerSecond: '320.13 pages/s',
  });
  assert.equal(rows.find(({ key }) => key === 'slabUnreclaimableBytes').label, 'Unreclaimable slab');
});

test('small known byte or swap measurements do not round to an invented zero', () => {
  const { rows } = formatHostPressure({
    status: 'current', readings: { slabUnreclaimableBytes: 1024, swapInPagesPerSecond: 0.0001 },
  });
  assert.equal(values(rows).slabUnreclaimableBytes, '1,024 B');
  assert.equal(values(rows).swapInPagesPerSecond, '<0.01 pages/s');
  assert.equal(values(rows).swapOutPagesPerSecond, 'Not reported');
});

test('current malformed numeric views are not coerced, rounded into bounds or echoed', () => {
  const { rows } = formatHostPressure({
    status: 'current',
    readings: {
      memoryAvailableBytes: '0',
      memoryTotalBytes: Infinity,
      slabUnreclaimableBytes: Number.MAX_SAFE_INTEGER + 1,
      memoryFullAvg10Hundredths: 10001,
      memoryFullAvg60Hundredths: -1,
      memoryFullAvg300Hundredths: 0.5,
      ioFullAvg10Hundredths: false,
      ioFullAvg60Hundredths: NaN,
      ioFullAvg300Hundredths: [],
      swapInPagesPerSecond: -0.001,
      swapOutPagesPerSecond: Number.MAX_SAFE_INTEGER + 1,
    },
  });
  assert.ok(rows.every(({ value }) => value === 'Not reported'));
  const inherited = Object.create({ swapInPagesPerSecond: 99 });
  assert.equal(values(formatHostPressure({ status: 'current', readings: inherited }).rows).swapInPagesPerSecond,
    'Not reported');
});

test('stale and unavailable states never inspect or expose an attached payload', () => {
  for (const [state, wantStatus, placeholder] of [
    ['stale', 'stale', 'No current measurement'],
    ['unavailable', 'unavailable', 'Unavailable'],
    ['observed', 'unavailable', 'Unavailable'],
    [undefined, 'unavailable', 'Unavailable'],
  ]) {
    const view = {
      status: state,
      get readings() { assert.fail('non-current payload was accessed'); },
    };
    const { status, rows } = formatHostPressure(view);
    assert.equal(status, wantStatus);
    assert.ok(rows.every(({ value }) => value === placeholder));
  }
  assert.ok(formatHostPressure(null).rows.every(({ value }) => value === 'Unavailable'));
});

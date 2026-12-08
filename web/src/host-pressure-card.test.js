import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { transformWithOxc } from 'vite';

test('host-pressure card renders passive, accessible diagnostics for verified display states', async t => {
  const source = await readFile(new URL('./host-pressure-card.jsx', import.meta.url), 'utf8');
  // Transform only this component, without starting a server or loading App.
  // Use the same installed React and formatter as ordinary module imports.
  const absolute = source.replaceAll("'react'", JSON.stringify(import.meta.resolve('react')))
    .replaceAll("'./host-pressure.js'", JSON.stringify(import.meta.resolve('./host-pressure.js')));
  const { code } = await transformWithOxc(absolute, 'host-pressure-card.jsx', { jsx: { runtime: 'classic' } });
  const { HostPressureCard } = await import('data:text/javascript;base64,' + Buffer.from(code).toString('base64'));
  const card = view => React.createElement(HostPressureCard, { view });
  const render = view => renderToStaticMarkup(card(view));

  await t.test('current data retains zero, units, groups and keyboard-free semantics', () => {
    const html = render({
      status: 'current',
      readings: {
        memoryAvailableBytes: 0,
        memoryTotalBytes: 8 * 1024 ** 3,
        slabUnreclaimableBytes: 6 * 1024 ** 3,
        memoryFullAvg10Hundredths: 63,
        ioFullAvg10Hundredths: 5,
        swapInPagesPerSecond: 0,
        swapOutPagesPerSecond: 713.25,
      },
    });
    assert.match(html, /^<section class="card" aria-labelledby="[^"]+" aria-describedby="[^"]+">/);
    assert.match(html, /<p role="status">Current host measurements\.<\/p>/);
    assert.match(html, /all non-idle tasks were stalled waiting for memory or I\/O/);
    assert.match(html, /It is not resource utilization/);
    for (const label of ['Host memory', 'Memory pressure', 'I/O pressure', 'Swap activity']) {
      assert.ok(html.includes('>' + label + '</h4>'), label);
    }
    for (const row of [
      '<dt>RAM available</dt><dd>0 B</dd>',
      '<dt>Total RAM</dt><dd>8 GiB</dd>',
      '<dt>Unreclaimable slab</dt><dd>6 GiB</dd>',
      '<dt>Full memory stall (10s)</dt><dd>0.63 %</dd>',
      '<dt>Full I/O stall (10s)</dt><dd>0.05 %</dd>',
      '<dt>Full memory stall (60s)</dt><dd>Not reported</dd>',
      '<dt>Swap in</dt><dd>0 pages/s</dd>',
      '<dt>Swap out</dt><dd>713.25 pages/s</dd>',
    ]) assert.ok(html.includes(row), row);
    assert.doesNotMatch(html, /<(?:a|button|form|input|select|textarea)(?: |>)/);
  });

  await t.test('synthetic memory/slab comparisons keep slab distinct from available RAM', () => {
    const mib = 1024 ** 2;
    const gib = 1024 ** 3;
    const sample = (available, slab) => render({
      status: 'current',
      readings: { memoryAvailableBytes: available, slabUnreclaimableBytes: slab },
    });
    // Synthetic host readings, not evidence that a particular host recovered.
    for (const [available, label] of [[182, '0.18 GiB'], [246, '0.24 GiB']]) {
      const before = sample(available * mib, 6083 * mib);
      assert.ok(before.includes('<dt>RAM available</dt><dd>' + label + '</dd>'));
      assert.ok(before.includes('<dt>Unreclaimable slab</dt><dd>5.94 GiB</dd>'));
    }
    const after = sample(6 * gib, 153 * mib);
    assert.ok(after.includes('<dt>RAM available</dt><dd>6 GiB</dd>'));
    assert.ok(after.includes('<dt>Unreclaimable slab</dt><dd>0.15 GiB</dd>'));
  });

  await t.test('zero full PSI does not imply healthy or report partial stalls', () => {
    const html = render({
      status: 'current',
      readings: { memoryFullAvg60Hundredths: 0, memorySomeAvg60Hundredths: 2500 },
    });
    assert.ok(html.includes('<dt>Full memory stall (60s)</dt><dd>0.00 %</dd>'));
    assert.match(html, /no simultaneous stall was visible at the reported precision/);
    assert.match(html, /does not rule out partial stalls affecting some tasks/);
    assert.match(html, /This view does not report partial pressure/);
    assert.doesNotMatch(html, /25\.00 %|healthy|no stalls/i);
  });

  await t.test('stale, unavailable and missing views cannot carry previous metrics', () => {
    for (const [status, notice, placeholder] of [
      ['stale', /reading is stale/, 'No current measurement'],
      ['unavailable', /measurements are unavailable/, 'Unavailable'],
    ]) {
      const html = render({ status, get readings() { assert.fail('historical metrics inspected'); } });
      assert.match(html, notice);
      const readings = [...html.matchAll(/<dd>([^<]+)<\/dd>/g)].map(match => match[1]);
      assert.equal(readings.length, 11);
      assert.ok(readings.every(value => value === placeholder));
      assert.doesNotMatch(html, /GiB|pages\/s|Not reported/);
    }
    assert.match(render(undefined), /measurements are unavailable/);
  });

  await t.test('multiple cards have unique headings and valid local descriptions', () => {
    const html = renderToStaticMarkup(React.createElement('div', null, card(), card()));
    const ids = [...html.matchAll(/(?:^| )id="([^"]+)"/g)].map(match => match[1]);
    const refs = [...html.matchAll(/aria-(?:labelledby|describedby)="([^"]+)"/g)].map(match => match[1]);
    assert.equal(ids.length, 14);
    assert.equal(new Set(ids).size, ids.length);
    assert.equal(refs.length, 16);
    assert.ok(refs.every(ref => ids.includes(ref)));
  });
});

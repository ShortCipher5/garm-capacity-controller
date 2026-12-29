import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const html = readFileSync(new URL("../../internal/observerview/dashboard.html", import.meta.url), "utf8");
const js = readFileSync(new URL("../../internal/observerview/dashboard.js", import.meta.url), "utf8");
const serverAt = Date.UTC(2026, 11, 4, 9);
const stamp = (offset) => new Date(serverAt + offset).toISOString();
const token = "ad".repeat(32);
const current = (host, timeout, measurements) => ({
  host, status: "current", last_observed_at: stamp(-500), sample_expires_at: stamp(timeout),
  sample_remaining_ms: Math.min(timeout, 90000),
  readings: measurements,
});

function mount(initial) {
  const item = () => ({
    children: [], attributes: {}, handlers: {}, textContent: "", hidden: true,
    append(...items) { this.children.push(...items); },
    replaceChildren() { this.children = []; },
    setAttribute(k, v) { this.attributes[k] = v; },
    addEventListener(k, f) { this.handlers[k] = f; },
    click() { return this.handlers.click(); },
  });
  const ids = Object.fromEntries([...html.matchAll(/ id="([^"]+)"/g)].map(m => [m[1], item()]));
  ids.token.value = token;
  ids.auto.checked = false;
  const events = {};
  const document = {
    addEventListener(k, f) { events[k] = f; },
    hidden: false,
    defaultView: { addEventListener(k, f) { events[k] = f; } },
    createElement: item,
    getElementById: (id) => ids[id],
  };
  const timers = new Map();
  let monotonic = 0, wall = serverAt - 62 * 60000, requests = 0, next = 0, refresh;
  let snapshot = initial, networkDelay = 800, responseStatus = 200, lastClick;
  ids.refresh.click = () => (lastClick = ids.refresh.handlers.click());
  class BrowserDate extends Date { static now() { return wall; } }
  const advance = (ms, wallStep = ms) => { monotonic += ms; wall += wallStep; };
  vm.runInNewContext(js, { AbortController, AbortSignal,
    Date: BrowserDate,
    document,
    performance: { now: () => monotonic },
    setInterval: (fn, interval) => { assert.equal(interval, 30000); refresh = fn; },
    setTimeout: (fn, ms) => { timers.set(++next, { fn, ms }); return next; },
    clearTimeout: (id) => timers.delete(id),
    fetch: async (target, options) => {
      requests++;
      assert.equal(target, "/admin/api/v1/observer");
      assert.equal(options.headers.Authorization, "Bearer " + token);
      advance(networkDelay);
      return { status: responseStatus, json: async () => ({
        mode: "observation_only", observed_at: stamp(0), hosts: [],
        ...(snapshot === undefined ? {} : { host_pressure: snapshot }),
      }) };
    },
  });
  return {
    ids, timers, advance, tick: () => { refresh(); return lastClick; }, wake: () => events.visibilitychange(),
    restore: () => events.pageshow({ persisted: true }),
    setResponseStatus(status) { responseStatus = status; },
    setRows(rows) { snapshot = rows; }, requestCount: () => requests,
    setNetworkDelay(ms) { networkDelay = ms; },
    rows: () => ids["host-pressure-rows"].children,
  };
}

test("observer renders exact named holds and expires each with the existing snapshot clock", async () => {
  const f = mount([
    current("east-1", 2000, {
      memoryAvailableBytes: 0, memoryTotalBytes: 8388608, swapInPagesPerSecond: 0,
      memoryFullAvg10Hundredths: 5, memoryFullAvg60Hundredths: 1220, memoryFullAvg300Hundredths: 0,
      ioFullAvg10Hundredths: 200, ioFullAvg60Hundredths: 301, ioFullAvg300Hundredths: 7550,
    }),
    current("West-2", 7000, { memoryAvailableBytes: 2097152, slabUnreclaimableBytes: 1048576 }),
    { host: "stale", status: "stale", readings: { memoryAvailableBytes: 427819008 } },
  ]);
  await f.ids.refresh.click();
  assert.equal(f.ids["host-pressure"].hidden, false);
  const [east, west, stale] = f.rows();
  for (const [card, host] of [[east, "east-1"], [west, "West-2"], [stale, "stale"]]) {
    assert.equal(card.children[0].textContent, "Host pressure: " + host);
    assert.equal(card.attributes["aria-labelledby"], card.children[0].id);
  }
  assert.match(east.children[1].textContent, /RAM available 0 MiB of 8 MiB/);
  assert.match(east.children[1].textContent, /full pressure memory 10s 0\.05 %, 60s 12\.20 %, 300s 0\.00 %/);
  assert.match(east.children[1].textContent, /full pressure I\/O 10s 2\.00 %, 60s 3\.01 %, 300s 75\.50 %/);
  assert.match(east.children[1].textContent, /swap in 0 pages\/s/);
  assert.match(west.children[1].textContent, /RAM available 2 MiB/);
  assert.doesNotMatch(stale.children[1].textContent, /MiB/);
  assert.deepEqual([...f.timers.values()].map(t => t.ms), [1200, 6200]);

  // Timer expiry doesn't depend on auto-refresh. A subsequent visibility
  // event also recognizes a local wall rollback, with no interval or fetch.
  f.advance(1200);
  f.timers.values().next().value.fn();
  assert.match(east.children[1].textContent, /stale/);
  assert.doesNotMatch(east.children[1].textContent, /MiB|pages\/s|10s|60s|300s|%/);
  assert.match(west.children[1].textContent, /RAM available 2 MiB/);
  f.wake();
  f.advance(0, -500);
  f.wake();
  assert.match(west.children[1].textContent, /stale/);
  assert.doesNotMatch(west.children[1].textContent, /MiB/);
  f.tick();
  assert.equal(f.requestCount(), 1);
});

test("observer suppresses slow, ill-formed and ambiguous pressure without losing legacy views", async () => {
  const f = mount([
    current("elapsed", 500, { memoryAvailableBytes: 7340032 }),
    { ...current("bad-time", 7000, { memoryAvailableBytes: 9437184 }), sample_expires_at: "tomorrow" },
    { host: "withdrawn", status: "unavailable", readings: { memoryAvailableBytes: 10485760 } },
  ]);
  await f.ids.refresh.click();
  assert.equal(f.timers.size, 0);
  assert.equal(f.rows().length, 3);
  for (const r of f.rows()) assert.doesNotMatch(r.children[1].textContent, /MiB|pages\/s/);

  f.setRows([current("same", 2000, {}), current("same", 7000, {})]);
  await f.ids.refresh.click();
  assert.equal(f.rows().length, 0);
  assert.equal(f.ids["host-pressure"].hidden, true);
  assert.equal(f.ids.snapshot.hidden, false);

  f.setRows([current("not/a/host", 2000, {})]);
  await f.ids.refresh.click();
  assert.equal(f.rows().length, 0);
  f.setRows(undefined);
  await f.ids.refresh.click();
  assert.equal(f.rows().length, 0);
  assert.equal(f.ids["host-pressure"].hidden, true);
  assert.equal(f.ids.snapshot.hidden, false);
});

test("observer caps the pressure lease and clears pressure on token or snapshot replacement", async () => {
  const f = mount([current("ready", 100000, { memoryAvailableBytes: 0, memoryFullAvg300Hundredths: 2110 })]);
  f.setNetworkDelay(0);
  await f.ids.refresh.click();
  assert.equal(f.timers.values().next().value.ms, 90000);
  assert.match(f.rows()[0].children[1].textContent, /300s 21\.10 %/);
  f.ids.token.handlers.input();
  assert.equal(f.rows().length, 0);
  assert.equal(f.timers.size, 0);
  assert.equal(f.ids["host-pressure"].hidden, true);
  await f.ids.refresh.click();
  f.setRows([]);
  await f.ids.refresh.click();
  assert.equal(f.rows().length, 0);
  assert.equal(f.timers.size, 0);
  assert.equal(f.ids["host-pressure"].hidden, true);
});

test("relative gateway budget beats a future wall expiry after gateway rollback", async () => {
  const f = mount([
    { ...current("rolled-back", 80000, { memoryAvailableBytes: 2097152 }), sample_remaining_ms: 1000 },
    { ...current("consumed-in-flight", 80000, { memoryAvailableBytes: 3145728 }), sample_remaining_ms: 500 },
    { ...current("not-proven", 80000, { memoryAvailableBytes: 4194304 }), sample_remaining_ms: undefined },
  ]);
  await f.ids.refresh.click();
  const [ready, expired, unknown] = f.rows();
  assert.match(ready.children[1].textContent, /RAM available 2 MiB/);
  for (const row of [expired, unknown]) assert.doesNotMatch(row.children[1].textContent, /MiB/);
  assert.deepEqual([...f.timers.values()].map(t => t.ms), [200]);
  f.advance(200);
  f.wake();
  assert.match(ready.children[1].textContent, /stale/);
  assert.doesNotMatch(ready.children[1].textContent, /MiB/);
});

test("full pressure horizons keep missing, malformed and zero values distinct", async () => {
  const f = mount([
    current("mixed-windows", 8000, {
      memoryFullAvg10Hundredths: null, memoryFullAvg60Hundredths: 0, memoryFullAvg300Hundredths: 10001,
      ioFullAvg10Hundredths: "125", ioFullAvg60Hundredths: 350,
    }),
    current("second-host", 8000, { memoryFullAvg300Hundredths: 925 }),
  ]);
  await f.ids.refresh.click();
  const [mixed, other] = f.rows().map(row => row.children[1].textContent);
  assert.match(mixed, /full pressure memory 10s unobserved, 60s 0\.00 %, 300s unobserved/);
  assert.match(mixed, /full pressure I\/O 10s unobserved, 60s 3\.50 %, 300s unobserved/);
  assert.match(other, /full pressure memory 10s unobserved, 60s unobserved, 300s 9\.25 %/);
  assert.equal(f.requestCount(), 1);
});

test("malformed swap values are individually unobserved and cannot break other hosts", async () => {
  const f = mount([
    current("one", 8000, { memoryAvailableBytes: 2097152, swapInPagesPerSecond: [], swapOutPagesPerSecond: {} }),
    current("two", 8000, { swapInPagesPerSecond: true, swapOutPagesPerSecond: "42" }),
    current("three", 8000, { swapInPagesPerSecond: null, swapOutPagesPerSecond: -5 }),
    current("four", 8000, { swapInPagesPerSecond: { valueOf: null, toString: null }, swapOutPagesPerSecond: 0 }),
  ]);
  await f.ids.refresh.click();
  const rows = f.rows().map(row => row.children[1].textContent);
  assert.equal(rows.length, 4);
  for (const row of rows.slice(0, 3)) assert.match(row, /swap in unobserved, out unobserved\./);
  assert.match(rows[0], /RAM available 2 MiB/);
  assert.match(rows[3], /swap in unobserved, out 0 pages\/s\./);
});

test("auto refresh recovers after a temporary observation failure without retaining readings", async () => {
  const f = mount([current("ready", 8000, { memoryAvailableBytes: 2097152 })]);
  f.ids.auto.checked = true;
  await f.tick();
  assert.equal(f.requestCount(), 0, "checking Auto cannot start requests before manual refresh");

  f.setResponseStatus(502);
  await f.ids.refresh.click();
  await f.tick();
  assert.equal(f.requestCount(), 1, "an initial unsuccessful refresh cannot arm Auto");

  f.setResponseStatus(200);
  await f.ids.refresh.click();
  assert.match(f.rows()[0].children[1].textContent, /RAM available 2 MiB/);

  f.setResponseStatus(502);
  const failedRequest = f.tick();
  assert.equal(f.rows().length, 0, "clear previous pressure immediately");
  assert.equal(f.ids.snapshot.hidden, true);
  await f.tick();
  await failedRequest;
  assert.equal(f.requestCount(), 3, "do not overlap an in-flight auto refresh");
  assert.equal(f.rows().length, 0);
  assert.equal(f.ids["host-pressure"].hidden, true);
  assert.equal(f.timers.size, 0);
  assert.match(f.ids.status.textContent, /unavailable/i);

  f.setResponseStatus(200);
  f.setRows([current("ready", 8000, { memoryAvailableBytes: 3145728 })]);
  f.ids.auto.checked = false;
  await f.tick();
  assert.equal(f.requestCount(), 3, "respect Auto being off");
  f.ids.auto.checked = true;
  await f.tick();
  assert.equal(f.requestCount(), 4);
  assert.match(f.rows()[0].children[1].textContent, /RAM available 3 MiB/);

  f.ids.token.value = "ab".repeat(32);
  f.ids.token.handlers.input();
  await f.tick();
  assert.equal(f.requestCount(), 4, "a different token requires another manual refresh");
  assert.equal(f.rows().length, 0);
});

for (const status of [401, 403]) {
  test(`auto refresh stops after HTTP ${status} until another successful manual refresh`, async () => {
    const f = mount([current("ready", 8000, { memoryAvailableBytes: 2097152 })]);
    f.ids.auto.checked = true;
    await f.ids.refresh.click();
    f.setResponseStatus(status);
    await f.tick();
    assert.match(f.ids.status.textContent, /token was not accepted/i);
    assert.equal(f.rows().length, 0);
    f.setResponseStatus(200);
    await f.tick();
    assert.equal(f.requestCount(), 2, "never retry a rejected credential unattended");
    await f.ids.refresh.click();
    await f.tick();
    assert.equal(f.requestCount(), 4, "manual refresh can restore polling");
    assert.match(f.rows()[0].children[1].textContent, /RAM available 2 MiB/);
  });
}

test("pressure shows the current host sample time in UTC, not snapshot or browser time", async () => {
  const f = mount([
    { ...current("one", 2000, {}), last_observed_at: "2026-12-04T16:59:59.500+08:00" },
    { ...current("two", 7000, {}), last_observed_at: stamp(-200) },
    { ...current("old", 7000, {}), status: "stale" },
    { ...current("missing", 7000, {}), status: "unavailable" },
    { ...current("future", 7000, {}), last_observed_at: stamp(1) },
  ]);
  await f.ids.refresh.click();
  const [one, two, old, missing, future] = f.rows().map(row => row.children[1]);
  assert.ok(one.textContent.includes("Sample observed at " + stamp(-500) + " (UTC)."));
  assert.ok(two.textContent.includes("Sample observed at " + stamp(-200) + " (UTC)."));
  for (const line of [old, missing, future]) assert.doesNotMatch(line.textContent, /Sample observed|2026/);
  assert.match(old.textContent, /stale/);
  assert.match(missing.textContent, /unavailable/);
  assert.match(future.textContent, /stale/);
  f.advance(1200);
  f.timers.values().next().value.fn();
  assert.doesNotMatch(one.textContent, /Sample observed|2026/);
  assert.match(one.textContent, /stale/);
  assert.match(two.textContent, /Sample observed/);
  f.ids.token.handlers.input();
  assert.equal(f.rows().length, 0);
  assert.equal(f.requestCount(), 1);
});

test("back-forward cache restore clears elapsed pressure without timers or network", async () => {
  const f = mount([current("sleeping", 2000, { memoryAvailableBytes: 2097152 })]);
  await f.ids.refresh.click();
  const line = f.rows()[0].children[1];
  assert.match(line.textContent, /RAM available 2 MiB.*Sample observed/);
  // Wall time advanced during suspension while the monotonic clock paused.
  f.advance(0, 4000);
  f.restore();
  assert.match(line.textContent, /stale/);
  assert.doesNotMatch(line.textContent, /MiB|Sample observed/);
  assert.equal(f.requestCount(), 1);
});

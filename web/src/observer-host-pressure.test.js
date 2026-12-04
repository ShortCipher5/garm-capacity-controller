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
    createElement: item,
    getElementById: (id) => ids[id],
  };
  const timers = new Map();
  let monotonic = 0, wall = serverAt - 62 * 60000, requests = 0, next = 0, refresh;
  let snapshot = initial, networkDelay = 800;
  class BrowserDate extends Date { static now() { return wall; } }
  const advance = (ms, wallStep = ms) => { monotonic += ms; wall += wallStep; };
  vm.runInNewContext(js, {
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
      return { status: 200, json: async () => ({
        mode: "observation_only", observed_at: stamp(0), hosts: [],
        ...(snapshot === undefined ? {} : { host_pressure: snapshot }),
      }) };
    },
  });
  return {
    ids, timers, advance, tick: () => refresh(), wake: () => events.visibilitychange(),
    setRows(rows) { snapshot = rows; }, requestCount: () => requests,
    setNetworkDelay(ms) { networkDelay = ms; },
    rows: () => ids["host-pressure-rows"].children,
  };
}

test("observer renders exact named holds and expires each with the existing snapshot clock", async () => {
  const f = mount([
    current("east-1", 2000, { memoryAvailableBytes: 0, memoryTotalBytes: 8388608, memoryFullAvg10Hundredths: 5, swapInPagesPerSecond: 0 }),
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
  assert.match(east.children[1].textContent, /memory 0\.05 %/);
  assert.match(east.children[1].textContent, /swap in 0 pages\/s/);
  assert.match(west.children[1].textContent, /RAM available 2 MiB/);
  assert.doesNotMatch(stale.children[1].textContent, /MiB/);
  assert.deepEqual([...f.timers.values()].map(t => t.ms), [1200, 6200]);

  // Timer expiry doesn't depend on auto-refresh. A subsequent visibility
  // event also recognizes a local wall rollback, with no interval or fetch.
  f.advance(1200);
  f.timers.values().next().value.fn();
  assert.match(east.children[1].textContent, /stale/);
  assert.doesNotMatch(east.children[1].textContent, /MiB|pages\/s/);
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
  const f = mount([current("ready", 100000, { memoryAvailableBytes: 0 })]);
  f.setNetworkDelay(0);
  await f.ids.refresh.click();
  assert.equal(f.timers.values().next().value.ms, 90000);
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

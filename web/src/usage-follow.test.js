import test from "node:test";
import assert from "node:assert/strict";
import { FOLLOW_INTERVAL_MS, followHistory, watchUsage } from "./usage-follow.js";

function clock() {
  let handle = 0;
  const timers = new Map();
  return {
    timers,
    schedule(fn, delay) {
      assert.equal(delay, FOLLOW_INTERVAL_MS);
      timers.set(++handle, fn);
      return handle;
    },
    cancel(id) { timers.delete(id); },
    tick() {
      assert.equal(timers.size, 1);
      const [[id, fire]] = timers;
      timers.delete(id);
      return fire();
    },
  };
}
function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

test("paused and closed follow never starts or commits a late read", async () => {
  const env = clock(), slot = {}, seen = [];
  let visible = false, calls = 0;
  const held = deferred(), signals = [];
  const watcher = watchUsage({
    ...env, slot, eligible: () => visible,
    read(signal) { calls++; signals.push(signal); return held.promise; },
    onResult: x => seen.push(x), onError: assert.fail,
  });
  watcher.sync();
  assert.equal(env.timers.size, 0);
  visible = true;
  watcher.sync(); watcher.sync();
  assert.equal(calls, 0);
  const pending = env.tick();
  assert.equal(calls, 1);
  watcher.sync();
  assert.equal(env.timers.size, 0);
  visible = false;
  watcher.sync();
  assert.equal(signals[0].aborted, true);
  visible = true;
  watcher.sync();
  assert.equal(env.timers.size, 0);
  held.resolve(["stale"]);
  await pending;
  assert.deepEqual(seen, []);
  assert.equal(env.timers.size, 1);
  watcher.close();
  assert.equal(env.timers.size, 0);
});

test("one slot survives a host switch until the canceled request settles", async () => {
  const a = clock(), b = clock(), slot = {}, held = deferred();
  let secondary = 0;
  const first = watchUsage({
    ...a, slot, eligible: () => true, read: () => held.promise, onResult: assert.fail, onError: assert.fail,
  });
  const replacement = watchUsage({
    ...b, slot, eligible: () => true, read: async () => { secondary++; return []; },
    onResult: () => {}, onError: assert.fail,
  });
  first.sync();
  const pending = a.tick();
  first.close();
  replacement.sync();
  await b.tick();
  assert.equal(secondary, 0);
  held.resolve([]);
  await pending;
  await b.tick();
  assert.equal(secondary, 1);
  replacement.close();
});

test("a read failure stops polling without pretending the read finished successfully", async () => {
  const env = clock(), slot = {};
  let failures = 0;
  const watcher = watchUsage({
    ...env, slot, eligible: () => true,
    read: async () => { throw Error("fixture failure"); },
    onResult: assert.fail, onError: () => failures++,
  });
  watcher.sync();
  await env.tick();
  watcher.sync();
  assert.equal(failures, 1);
  assert.equal(env.timers.size, 0);
});

test("an empty, unchanged, or older follow result cannot displace validated history", () => {
  const a = [{ sampled_at: "2026-12-01T00:00:01Z" }];
  const b = [{ sampled_at: "2026-12-01T00:00:02Z" }];
  assert.deepEqual(followHistory(a, b), { samples: b, state: "updated" });
  assert.deepEqual(followHistory(b, b), { samples: b, state: "unchanged" });
  assert.deepEqual(followHistory(b, a), { samples: b, state: "unavailable" });
  assert.deepEqual(followHistory(b, []), { samples: b, state: "unavailable" });
  assert.deepEqual(followHistory(undefined, []), { samples: undefined, state: "unavailable" });
});

test("same-millisecond nanosecond advancement survives offset normalization", () => {
  const old = [{ sampled_at: "2026-12-01T00:00:01.123456781Z" }];
  const next = [{ sampled_at: "2026-12-01T02:00:01.123456782+02:00" }];
  const sameNext = [{ sampled_at: "2026-11-30T19:00:01.123456782-05:00" }];
  const earlierSecond = [{ sampled_at: "2026-12-01T02:00:00.999999999+02:00" }];
  assert.deepEqual(followHistory(old, next), { samples: next, state: "updated" });
  assert.deepEqual(followHistory(next, sameNext), { samples: next, state: "unchanged" });
  assert.deepEqual(followHistory(next, old), { samples: next, state: "unavailable" });
  assert.deepEqual(followHistory(next, earlierSecond), { samples: next, state: "unavailable" });
});

test("a new read callback cannot clear a selected host's failure latch", async () => {
  const env = clock(), slot = {}, failure = { current: false };
  let replacements = 0;
  const common = { ...env, slot, failure, eligible: () => true };
  const original = watchUsage({
    ...common, read: async () => { throw Error("fixture failure"); },
    onResult: assert.fail, onError() {},
  });
  original.sync();
  await env.tick();
  assert.equal(failure.current, true);
  original.close();

  const replacement = watchUsage({
    ...common, read: async () => { replacements++; return []; },
    onResult() {}, onError: assert.fail,
  });
  replacement.sync();
  assert.equal(env.timers.size, 0);

  // User toggled off and back on, the only host-local latch reset.
  replacement.close();
  failure.current = false;
  const optedIn = watchUsage({
    ...common, read: async () => { replacements++; return []; },
    onResult() {}, onError: assert.fail,
  });
  optedIn.sync();
  await env.tick();
  assert.equal(replacements, 1);
  optedIn.close();
});

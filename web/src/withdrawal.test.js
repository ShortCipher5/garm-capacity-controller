import test from "node:test";
import assert from "node:assert/strict";
import {
  retainRoutes,
  originalsFor,
  compareOriginals,
  withdrawalReview,
} from "./withdrawal.js";
import { matchReference } from "./handoff.js";
import {
  discoveryBaseline,
  discoveryChanges,
  compareInventory,
  rolloutStatus,
} from "./continuity.js";

test("lost withdrawal read retains each original, including a release on a sibling server", () => {
  const a = {
    host: "one",
    pool: "p",
    request_key: "a",
    job_id: "1",
    workflow_id: "9",
    state: "consumed",
  };
  const b = { ...a, host: "two", request_key: "b", job_id: "2" };
  const saved = [a, b].map((l) => ({
    ...l,
    originals: originalsFor(l, [a, b]),
  }));
  const now = [{ ...b, state: "released", release: { release_id: "matched" } }];
  assert.equal(compareOriginals(saved[0], now)[0].state, "unresolved");
  const renewed = retainRoutes(saved, [b], now);
  assert.equal(renewed.length, 2);
  assert.deepEqual(renewed[0].originals, saved[0].originals);
  assert.deepEqual(
    retainRoutes(saved, [a], [])[0].originals,
    saved[0].originals,
  );
  assert.equal(compareOriginals(saved[1], now)[0].release, "matched");
  assert.equal(compareOriginals(saved[1], null)[0].release, null);
  assert.equal(
    compareOriginals(saved[1], [{ ...now[0], workflow_id: "10" }])[0].release,
    null,
  );
  assert.equal(compareOriginals(saved[1], [...now, ...now])[0].release, null);
  assert.equal(
    compareOriginals(saved[0], [{ ...a, request_key: "c" }])[1].added,
    true,
  );
});

test("a missing route cannot confirm native removal or attest zero charges", () => {
  const base = {
    repository_id: "r",
    policy_revision: 1,
    in_broker_policy: false,
    unlink_blockers: ["not linked"],
    active_reservations: 0,
    unknown_reservations: 0,
    inventory_count: 0,
    unused_grants: 0,
  };
  const check = (v) => withdrawalReview("repository", "r", 1, v);
  assert.equal(check(base).stage, "Controller unlink unconfirmed");
  assert.equal(check(base).counts.length, 0);
  assert.equal(
    check({ ...base, unlink_recorded: true }).native,
    "Native removal unconfirmed",
  );
  const status = {
    ...base,
    unlink_recorded: true,
    stock_handoff: {
      status: "verified_native_removal",
      observed_at: "2026-12-05T03:00:00Z",
    },
  };
  assert.match(check(status).native, /last verified/);
  assert.equal(
    check({ ...status, upstream_garm_found: true }).native,
    "GARM registration present",
  );
  assert.throws(() => check({ ...base, policy_revision: 2 }));
  assert.throws(() => check({ ...base, repository_id: "other" }));
  assert.match(
    check({ ...base, in_broker_policy: true, unknown_reservations: 1 }).stage,
    /Outstanding/,
  );
  const host = {
    ...base,
    host_id: "one",
    decommission_ready: true,
    decommission_blockers: [],
    native_domain_bindings: 1,
  };
  assert.match(withdrawalReview("server", "one", 1, host).stage, /Outstanding/);
});

test("a local pool reference rejects changed site, missing pool and replacement profile revision", async () => {
  const pool = {
    pool_id: "shared",
    size_profile: "small",
    size_profile_sequence: 3,
  };
  const summary = (p) => ({ repositories: [{ repository_id: "r", pools: p }] });
  const source = await matchReference(summary([pool]), "site", "shared", "");
  assert.ok(source);
  const check = (p, site = "site") =>
    matchReference(summary(p), site, "", source.key);
  assert.deepEqual(await check([pool]), source);
  assert.equal(await check([pool], "another"), null);
  assert.equal(await check([pool, pool]), null);
  assert.equal(await check([]), null);
  assert.equal(await check([{ ...pool, size_profile_sequence: 4 }]), null);
});

test("discovery reinspection tracks changed capabilities and excludes reviews or guest identities", () => {
  const result = {
    profile_id: "host",
    connection_revision: 1,
    review: { id: "excluded" },
    guests: [{ name: "excluded" }],
    identity: { server_version: "1" },
    connected_enrollment_capability: {
      storage_driver: "dir",
      cpu_millis_total: 4000,
    },
  };
  const baseline = discoveryBaseline(result);
  assert.doesNotMatch(JSON.stringify(baseline), /excluded/);
  assert.equal(
    discoveryChanges(baseline, { ...result, profile_id: "other" }),
    null,
  );
  assert.deepEqual(
    discoveryChanges(baseline, { ...result, connection_revision: 2 }),
    ["connection · 1 → 2"],
  );
  assert.deepEqual(
    discoveryChanges(baseline, {
      ...result,
      connected_enrollment_capability: { storage_driver: "zfs" },
    }),
    ["backend · dir → zfs", "cpu · 4000 → unknown"],
  );
});

test("disabled recovery compares both windows and rollout history stays backend and site scoped", () => {
  assert.equal(compareInventory(["a"], null), null);
  assert.deepEqual(compareInventory(["a", "b"], ["b", "c"]), {
    onlyCopy: ["a"],
    onlyCurrent: ["c"],
  });
  const old = {
    "Site alias": "east",
    mode: "Fixed",
    backend: "DIR",
    date: "2026-01-02",
    Release: "a",
    Topology: "pair",
  };
  const next = { ...old, date: "2026-01-03", Release: "b" };
  const other = { ...old, backend: "ZFS" };
  const board = [old, next, other];
  assert.equal(rolloutStatus(board, old), "Historical");
  assert.match(rolloutStatus(board, next), /Changed/);
  assert.equal(rolloutStatus(board, other), "Review required");
  assert.equal(
    rolloutStatus(board, { ...old, "Site alias": "west" }),
    "Review required",
  );
  assert.match(
    rolloutStatus([...board, { ...next, Topology: "single" }], next),
    /Conflicting/,
  );
});

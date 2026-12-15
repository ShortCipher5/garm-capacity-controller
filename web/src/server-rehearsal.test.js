import test from "node:test";
import assert from "node:assert/strict";
import { replacementPlan } from "./server-rehearsal.js";

const size = (n) => ({
  cpu_millis: n * 1000,
  ram_mib: n * 2048,
  disk_mib: n * 20480,
  runners: n,
});
function fixture() {
  const hosts = ["first", "second", "candidate"];
  const pools = ["one", "two", "three"];
  const data = {
    policy_revision: "v1",
    hosts: hosts.map((id) => ({ id, budget: size(3), allocated: size(2) })),
    pools: pools.map((id) => ({ id, hosts })),
    fleet_summary: { recent_lanes: [{ host: "candidate", pool: "one", job_id: 4 }] },
  };
  const scaling = {
    policy_revision: "v1",
    repositories: [{ pools: pools.map((pool_id) => ({
      pool_id, size_profile_resources: size(1),
    })) }],
    groups: [{ pools, hosts }],
  };
  const plan = (failed = false) =>
    replacementPlan(data, scaling, "", "candidate", pools, failed, true);
  return { data, scaling, plan };
}

test("adding and withdrawing a third server keeps existing charges and spends fallback budgets once", () => {
  const { data, plan } = fixture();
  const initial = structuredClone(data);
  const added = plan();
  assert.deepEqual(added.rows.map((r) => r.reserved), [true, false, false]);
  const withdrawn = plan(true);
  assert.equal(withdrawn.rows.some((r) => r.reserved), false);
  assert.deepEqual(withdrawn.rows.map((r) => r.backup), ["first", "second", undefined]);
  assert.deepEqual(withdrawn.fallback.get("first"), size(0));
  assert.deepEqual(withdrawn.fallback.get("second"), size(0));
  assert.equal(withdrawn.rows[0].lanes[0].job_id, 4);
  assert.deepEqual(withdrawn.target.allocated, size(2));
  assert.deepEqual(data, initial);
});

test("fallback requires matching group, known commitments and matching policy", () => {
  const { data, scaling, plan } = fixture();
  scaling.groups[0].hosts = ["second"];
  assert.equal(plan().rows[0].backup, "second");
  delete data.hosts[1].allocated;
  assert.equal(plan().rows[0].backup, undefined);
  scaling.policy_revision = "v2";
  assert.equal(plan().rows[0].fit, null);
  delete scaling.policy_revision;
  delete data.policy_revision;
  assert.equal(plan().rows[0].fit, null);
});

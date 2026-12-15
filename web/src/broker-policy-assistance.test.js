import { test } from "node:test";
import assert from "node:assert/strict";
import {
  policyReadback,
  canRestore,
  groupProposal,
  repositoryTransitions,
  policyHealth,
} from "./broker-policy-assistance.js";
import {
  profileBottleneck,
  replacementPlan,
  dependencyChanges,
} from "./server-rehearsal.js";
const id = (n) => "00000000-0000-4000-8000-" + String(n).padStart(12, "0");
const size = (n, slots = n) => ({
  cpu_millis: n * 1000,
  ram_mib: n * 2048,
  disk_mib: n * 20480,
  runners: slots,
});
function fixture() {
  const repositories = [1, 2].map((n) => ({
    id: id(n),
    weight: n,
    max_runners: 3,
    pools: [{ id: id(n + 2), max_runners: 2, warm_idle: 0 }],
  }));
  return {
    workflow_bound_pools: [id(4)],
    pool_sizes: { [id(3)]: "small", [id(4)]: "medium" },
    policy: {
      revision: 1,
      repositories,
      groups: [
        {
          id: id(5),
          name: "Both",
          hosts: ["birch"],
          limit: size(4),
          repositories: repositories.map((r) => r.id),
          pools: [],
        },
      ],
    },
  };
}
test("templates retain excluded rows, skip guarded idle and refuse an inconsistent draft atomically", () => {
  const view = fixture(),
    before = structuredClone(view);
  const fields = {
    weight: "7",
    priority: "1",
    cap: "",
    pool: "",
    idle: "1",
    profile: "",
  };
  const proposed = groupProposal(view, id(5), fields, [id(1)]);
  assert.equal(proposed.draft.repositories[0].weight, 7);
  assert.equal(proposed.draft.repositories[0].pools[0].warm_idle, 1);
  assert.deepEqual(
    proposed.draft.repositories[1],
    before.policy.repositories[1],
  );
  assert.equal(
    groupProposal(view, id(5), fields, [id(2)]).draft.repositories[1].pools[0]
      .warm_idle,
    0,
  );
  assert.throws(() =>
    groupProposal(view, id(5), { ...fields, cap: "1" }, [id(1), id(2)]),
  );
  assert.throws(() => groupProposal(view, id(5), fields, [id(3)]));
  assert.deepEqual(view, before);
});
test("a single pool assignment cannot propagate a repository change into another group", () => {
  const v = fixture();
  v.policy.groups[0].repositories = [];
  v.policy.groups[0].pools = [id(3)];
  v.policy.repositories[0].pools.push({
    id: id(7),
    max_runners: 1,
    warm_idle: 0,
  });
  assert.throws(
    () =>
      groupProposal(
        v,
        id(5),
        { weight: "2", priority: "", cap: "", pool: "", idle: "", profile: "" },
        [id(1)],
      ),
    /other groups/,
  );
});
test("unconfirmed writes require a fresh exact successor and structural changes require separate review", () => {
  const base = fixture().policy,
    draft = structuredClone(base);
  draft.repositories[0].weight = 4;
  assert.equal(canRestore(base, draft, base), true);
  assert.equal(policyReadback(base, draft, base), "unchanged");
  assert.equal(
    policyReadback(base, draft, { ...draft, revision: 2 }),
    "matches",
  );
  assert.equal(
    policyReadback(base, draft, { ...draft, revision: 3 }),
    "changed",
  );
  assert.equal(
    policyReadback(base, draft, { ...base, revision: 2 }),
    "changed",
  );
  assert.throws(() => policyReadback(base, draft, { ...base, revision: 0 }));
  draft.groups[0].hosts = ["atlas"];
  assert.equal(canRestore(base, draft, base), false);
});
test("rename, ownership change, disappearance and reuse keep independent identities", () => {
  const old = {
    id: "1",
    owner_id: "3",
    name: "docs",
    owner: "team",
    registration: id(1),
  };
  const compare = (next) => repositoryTransitions([old], next)[0].state;
  assert.equal(compare([{ ...old, name: "manual" }]), "renamed");
  assert.equal(compare([{ ...old, owner_id: "2" }]), "ownership changed");
  assert.equal(compare([{ ...old, id: "4" }]), "name reused");
  assert.equal(compare([]), "access unavailable");
  assert.equal(compare([old]), "unchanged");
});
test("configuration health retains charges above lowered limits and missing rows stay unknown", () => {
  const v = fixture();
  v.status = {
    pools: [
      {
        pool: id(3),
        repository: id(1),
        mapping: "recorded",
        charged: { runners: 4 },
      },
    ],
  };
  const rows = policyHealth(v, {}, []);
  assert.equal(rows[0].charged, 4);
  assert.ok(rows[0].findings.some((x) => x.includes("retained charges")));
  assert.equal(rows[1].charged, null);
});
test("replacement consumes the new budget once and retains original obligations even during failure", () => {
  const data = {
    policy_revision: 8,
    hosts: [
      { id: "atlas", budget: size(12), allocated: size(4) },
      { id: "birch", budget: size(4), allocated: size(1) },
    ],
    pools: ["a", "b"].map((id) => ({
      id,
      hosts: ["atlas"],
      allocated: size(1),
    })),
  };
  const scaling = {
    policy_revision: 8,
    repositories: [
      {
        repository_id: "r",
        pools: data.pools.map((p) => ({
          pool_id: p.id,
          size_profile: "medium",
          size_profile_resources: size(2, 1),
        })),
      },
    ],
  };
  const check = (failed) =>
    replacementPlan(data, scaling, "atlas", "birch", ["a", "b"], failed);
  assert.deepEqual(
    check(false).rows.map((r) => r.reserved),
    [true, false],
  );
  assert.deepEqual(
    check(true).rows.map((r) => r.reserved),
    [false, false],
  );
  assert.equal(check(true).original.allocated.runners, 4);
  assert.deepEqual(check(false).rows[0].alternate, []);
  assert.deepEqual(check(false).rows[1].fit.axes, [
    "CPU",
    "memory",
    "runner disk",
  ]);
  assert.equal(
    replacementPlan(data, scaling, "atlas", "atlas", [], false),
    null,
  );
  assert.equal(profileBottleneck({ ...size(4), disk_mib: "" }, size(1)), null);
  assert.deepEqual(
    profileBottleneck({ ...size(4), disk_mib: 20480 }, size(1)),
    { axes: ["runner disk"], count: 1 },
  );
  assert.deepEqual(
    dependencyChanges(
      { Incus: "configured", Monitor: "ready" },
      { Incus: "configured", Monitor: "stale" },
    ),
    ["Monitor"],
  );
});

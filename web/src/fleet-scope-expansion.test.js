import test from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";
import {
  detachFleetScope,
  enrollFleetScope,
  previewFleetScopeDetachment,
  previewFleetScopeEnrollment,
  reloadFleetEnrollments,
} from "./fleet-policy-client.js";

const token = "a".repeat(64);
const generation = 1;
const draft = {
  recipe: "host-c-pool-c",
  recipe_revision: "b".repeat(64),
  size_profile: "small",
  resources: { cpu_millis: 1000, ram_mib: 1024, disk_mib: 4096, runners: 1 },
  host_budget: { cpu_millis: 4000, ram_mib: 8192, disk_mib: 16384, runners: 4 },
  pool_budget: { cpu_millis: 1000, ram_mib: 1024, disk_mib: 4096, runners: 1 },
  group_id: "88888888-8888-4888-8888-888888888888",
  repository_weight: 1,
  repository_priority: 0,
};
const enrollPreview = {
  action: "enroll",
  host: "host-c",
  group_id: draft.group_id,
  repository_id: "repo-c",
  pool_id: "pool-c",
  review_sha256: "c".repeat(64),
  impact: {
    new_host: true, new_repository: true, new_group: false,
    host_budget: draft.host_budget, repository_weight: 1, repository_priority: 0,
    group_limits: { cpu_millis: 4000, ram_mib: 8192, disk_mib: 16384, runners: 2 },
    charged_runners: 0, policy_revision: 7, generation: 1, readiness_reset: true,
  },
};

function jsonResponse(status, body) {
  return { ok: status >= 200 && status < 300, status, json: async () => body };
}

test("blocked enrollment shows the writer's placement guidance before confirmation", async () => {
  const preview = blockers => previewFleetScopeEnrollment(token, generation, draft, {
    fetcher: async () => jsonResponse(200, { preview: { ...enrollPreview, blockers } }),
  });
  const guidance = "In Shared server groups, select the existing pools individually.";
  await assert.rejects(preview([guidance]), { message: guidance });
  await assert.rejects(preview([""]), /invalid enrollment preview/);
  await assert.rejects(preview("malformed"), /invalid enrollment preview/);
  assert.deepEqual(await preview([]), { ...enrollPreview, blockers: [] });
});

test("scope enrollment preview and commit send exact reviewed payloads without automatic retry", async () => {
  const calls = [];
  const fetcher = async (url, options) => {
    calls.push({ url, options, body: JSON.parse(options.body) });
    if (calls.length === 1) return jsonResponse(200, { preview: enrollPreview });
    return jsonResponse(200, { operation_id: calls[1].body.operation_id, generation: 1, replayed: false, audit_sequence: 42 });
  };
  const preview = await previewFleetScopeEnrollment(token, generation, draft, { fetcher });
  assert.deepEqual(preview, enrollPreview);
  assert.equal(calls[0].url, "/admin/api/v1/fleet-policy");
  assert.deepEqual(calls[0].body, { generation: 1, scope_enrollment: { draft, confirm: false } });
  assert.equal(calls[0].options.credentials, "same-origin");
  assert.equal(calls[0].options.redirect, "error");

  const opID = "d".repeat(64);
  const receipt = await enrollFleetScope(token, generation, { ...draft, reason: "add host c" }, enrollPreview.review_sha256, { operationId: opID, fetcher });
  assert.equal(receipt.audit_sequence, 42);
  assert.deepEqual(calls[1].body, { generation: 1, operation_id: opID, scope_enrollment: { draft: { ...draft, reason: "add host c" }, review_sha256: enrollPreview.review_sha256, confirm: true } });

  let attempts = 0;
  const broken = async () => { attempts++; throw new TypeError("lost response"); };
  await assert.rejects(enrollFleetScope(token, generation, draft, enrollPreview.review_sha256, { operationId: opID, fetcher: broken }), err => {
    assert.equal(err.operationId, opID);
    assert.match(err.message, /Outcome unknown/);
    return true;
  });
  assert.equal(attempts, 1);
});

test("scope detachment preview and commit validate digests and surface blockers", async () => {
  const change = { host: "host-c", group_id: draft.group_id, repository_id: "repo-c", pool_id: "pool-c", revision: 9 };
  const blocked = { ...enrollPreview, action: "detach", impact: { ...enrollPreview.impact, policy_revision: change.revision, charged_runners: 1 }, blockers: ["1 active or unknown reservation(s) remain charged on this pool."] };
  const bodies = [];
  const fetcher = async (_url, options) => {
    const body = JSON.parse(options.body);
    bodies.push(body);
    if (bodies.length === 1) return jsonResponse(200, { preview: blocked });
    return jsonResponse(200, { operation_id: body.operation_id, generation: 1, replayed: false, audit_sequence: 55 });
  };
  const preview = await previewFleetScopeDetachment(token, generation, change, { fetcher });
  assert.deepEqual(preview.blockers, blocked.blockers);
  assert.deepEqual(bodies[0], { generation: 1, scope_detachment: { change, confirm: false } });

  await assert.rejects(detachFleetScope(token, generation, { ...change, reason: "drain" }, { operationId: "e".repeat(64), fetcher }), /Review the scope detachment/);
  assert.equal(bodies.length, 1);

  const receipt = await detachFleetScope(token, generation, { ...change, review_sha256: preview.review_sha256, reason: "drained" }, { operationId: "e".repeat(64), fetcher });
  assert.equal(receipt.audit_sequence, 55);
  assert.equal(bodies[1].scope_detachment.confirm, true);
  assert.equal(bodies[1].scope_detachment.change.review_sha256, preview.review_sha256);
});

test("enrollment bundle reload and invalid credentials fail closed before or at the writer", async () => {
  let calls = 0;
  const fetcher = async (_url, options) => { calls++; assert.deepEqual(JSON.parse(options.body), { generation: 1, reload_enrollments: true }); return jsonResponse(200, { reloaded: true }); };
  await assert.rejects(previewFleetScopeEnrollment("bad", generation, draft, { fetcher }));
  assert.equal(calls, 0);
  const out = await reloadFleetEnrollments(token, generation, { fetcher });
  assert.deepEqual(out, { reloaded: true });
  await assert.rejects(reloadFleetEnrollments(token,generation,{fetcher:async()=>jsonResponse(503,{})}),/Reload incomplete.*suspend new work/);
  assert.equal(calls, 1);
  await assert.rejects(enrollFleetScope(token, generation, draft, "bad", { operationId: "f".repeat(64), fetcher }));
  assert.equal(calls, 1);
});

test("scope expansion components render only on an active writer generation", async () => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false }, appType: "custom" });
  try {
    const { FleetScopeEnrollment, FleetScopeDetachment } = await server.ssrLoadModule("/src/fleet-scope-expansion.jsx");
    const scope = { host: "host-c", group_id: draft.group_id, repository_id: "repo-c", pool_id: "pool-c" };
    assert.equal(renderToStaticMarkup(React.createElement(FleetScopeEnrollment, { generation: 0 })), "");
    const enroll = renderToStaticMarkup(React.createElement(FleetScopeEnrollment, { generation: 1, scopes: [], readMappings: async () => ({}) }));
    assert.match(enroll, /Add server, repository &amp; pool after activation/);
    assert.match(enroll, /Load available enrollments/);
    assert.match(enroll, /Recover a reviewed policy change/);

    assert.equal(renderToStaticMarkup(React.createElement(FleetScopeDetachment, { scope, generation: 0, revision: 1 })), "");
    const detach = renderToStaticMarkup(React.createElement(FleetScopeDetachment, { scope, generation: 1, revision: 1 }));
    assert.match(detach, /Review drain &amp; detach/);
  } finally {
    await server.close();
  }
});

test("scope reviews reject changed identity, stale policy and incomplete drain evidence", async () => {
  const change = { host: "host-c", group_id: draft.group_id, repository_id: "repo-c", pool_id: "pool-c", revision: 7 };
  const respond = preview => ({ fetcher: async () => jsonResponse(200, { preview }) });
  await assert.rejects(previewFleetScopeEnrollment(token, generation, draft, respond({ ...enrollPreview, group_id: "other" })), /invalid enrollment preview/);
  const drained = { ...enrollPreview, action: "detach", blockers: [] };
  for (const changed of [
    { pool_id: "other" }, { host: "other" }, { repository_id: "other" }, { group_id: "other" },
    { blockers: undefined }, { blockers: null }, { blockers: [null] },
    { impact: { ...drained.impact, policy_revision: 8 } },
    { impact: { ...drained.impact, generation: 2 } },
    { impact: { ...drained.impact, charged_runners: 1 } },
  ]) {
    await assert.rejects(previewFleetScopeDetachment(token, generation, change, respond({ ...drained, ...changed })), /invalid detachment preview/);
  }
  assert.deepEqual(await previewFleetScopeDetachment(token, generation, change, respond(drained)), drained);
});

test("an ambiguous scope receipt preserves the operation for recovery", async () => {
  const operationId = "e".repeat(64);
  for (const response of [jsonResponse(200, null), jsonResponse(200, {}), jsonResponse(503, {})]) {
    await assert.rejects(enrollFleetScope(token, generation, draft, enrollPreview.review_sha256,
      { operationId, fetcher: async () => response }), err => err.operationId === operationId);
  }
});

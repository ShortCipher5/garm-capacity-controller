import test from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";

test("RepositoryLifecyclePanel separates pause/drain, controller-only unlink, and stock GARM unsupported removal notice", async () => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false }, appType: "custom" });
  try {
    const { RepositoryLifecyclePanel } = await server.ssrLoadModule("/src/repository-lifecycle.jsx");

    // 1. Linked active repository on stock GARM v0.2.2 -> pause offered, unlink blocked, GARM remove shows stock guidance.
    const blockedHTML = renderToStaticMarkup(React.createElement(RepositoryLifecyclePanel, {
      repositories: [{ id: "11111111-2222-4333-8444-555555555555", owner: "acme", name: "app" }],
      initialView: {
        repository_id: "11111111-2222-4333-8444-555555555555",
        policy_revision: 1,
        management_enabled: true,
        in_broker_policy: true,
        max_runners: 4,
        claims_paused: false,
        pools: ["aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"],
        groups: [],
        active_reservations: 1,
        unknown_reservations: 0,
        inventory_count: 1,
        unlink_blockers: ["Pause/drain repository claims first.", "1 active runner reservation(s) remain charged on linked pool(s)."],
        unlink_ready: false,
        unlink_notice: "Controller unlink removes this repository from controller policy only.",
        upstream_garm_found: true,
        upstream_owner: "acme",
        upstream_name: "app",
        upstream_enabled_pool_count: 1,
        garm_removal_supported: false,
        garm_removal_guidance: "Automatic GARM repository registration removal requires a compatible garm-repository-origin/v1 endpoint.",
        github_repository_delete_blocked: true,
      },
    }));
    assert.match(blockedHTML, /Pause new repository placements/);
    assert.match(blockedHTML, /Controller unlink is blocked/);
    assert.match(blockedHTML, /Stock GARM v0\.2\.2 manual administration required/);
    assert.match(blockedHTML, /GitHub repositories are never deleted by this controller/);

    // 2. Unlinked repository with compatible removal backend -> separate upstream removal button shown.
    const compatHTML = renderToStaticMarkup(React.createElement(RepositoryLifecyclePanel, {
      repositories: [{ id: "11111111-2222-4333-8444-555555555555", owner: "acme", name: "app" }],
      initialView: {
        repository_id: "11111111-2222-4333-8444-555555555555",
        policy_revision: 3,
        management_enabled: true,
        unlink_recorded: true,
        in_broker_policy: false,
        max_runners: 0,
        claims_paused: true,
        pools: [],
        groups: [],
        active_reservations: 0,
        unknown_reservations: 0,
        inventory_count: 0,
        unlink_blockers: [],
        unlink_ready: false,
        unlink_notice: "Controller unlink removes this repository from controller policy only.",
        garm_removal_supported: true,
        garm_removal_guidance: "Compatible garm-repository-origin/v1 removal backend is configured.",
        github_repository_delete_blocked: true,
      },
    }));
    assert.match(compatHTML, /Remove upstream GARM registration/);
    assert.match(compatHTML, /Not linked in controller policy/);
  } finally {
    await server.close();
  }
});

test("placement and removal require matching revision, operation and repository receipts", async () => {
  const {pauseRepositoryClaims, resumeRepositoryClaims, unlinkRepository, removeGarmRepository} = await import("./garm-client.js");
  const request = {repository_id:"11111111-2222-4333-8444-555555555555",request_id:"22222222-3333-4444-8555-666666666666",revision:7,reason:"maintenance"};
  const token="a".repeat(64);
  const response = json => ({fetcher:async()=>({ok:true,status:200,json:async()=>json})});
  const paused = {repository_id:request.repository_id,policy_revision:8,paused:true};
  await pauseRepositoryClaims(token,request,response(paused));
  await assert.rejects(pauseRepositoryClaims(token,request,response({...paused,repository_id:request.request_id})),/receipt did not match/);
  await assert.rejects(pauseRepositoryClaims(token,request,response({...paused,policy_revision:9})),/receipt did not match/);
  await assert.rejects(resumeRepositoryClaims(token,request,response(paused)),/receipt did not match/);
  await assert.rejects(unlinkRepository(token,request,response({unlinked:true})),/receipt did not match/);
  await assert.rejects(removeGarmRepository(token,request,response({protocol:"garm-repository-origin/v1",request_id:request.repository_id,
    repository_id:request.repository_id,removed:true,github_repository_untouched:true})),/did not match/);
});

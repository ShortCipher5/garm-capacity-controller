import test from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";

test("placement decisions show the binding resource and preserve original receipt links", async t => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false } });
  t.after(() => server.close());
  const { FleetSummary } = await server.ssrLoadModule("/src/operator-overview.jsx");
  for (const [reason, expected] of Object.entries({
    global_cpu: "fleet CPU limit",
    group_ram: "shared group RAM limit",
    host_disk: "server disk limit",
    profile_runners: "size profile runner count limit",
    repository_runners: "repository runner count limit",
    pool_runners: "pool runner count limit",
    placement_budget: "placement limits",
    lane_occupied: "allocation lane is occupied",
    profile_disk_below_backing: "reserves less disk",
    unknown: "Review the placement decision",
  })) {
    const wait = { request_key: "key", operation_id: "original", job_id: "91", host: "fixture", reason, observed_at: "2026-01-01T00:00:00Z" };
    const data = { hosts: [], pools: [], fleet_summary: { recent_waits: [wait] } };
    const html = renderToStaticMarkup(React.createElement(FleetSummary, { data }));
    assert.ok(html.includes(expected), reason);
    assert.match(html, /href="#wait-original"/);
    assert.match(html, /Job 91/);
  }
});

test("incomplete runner states cannot imply zero holds or a verified held count",async t=>{
  const server = await createServer({server:{middlewareMode:true,hmr:false}});
  t.after(()=>server.close());
  const {FleetAttention,FleetSummary} = await server.ssrLoadModule("/src/operator-overview.jsx");
  const host = {id:"demo",allocated:{runners:1},runner_states:{held:2}};
  const data = {hosts:[host],pools:[]};
  const summary = renderToStaticMarkup(React.createElement(FleetSummary,{data}));
  assert.match(summary,/Fleet runner-state counts are unavailable/);
  assert.match(summary,/Queued and running GitHub job counts are unavailable/);
  const scaling = {groups:[{id:"team",limit:{runners:0,disk_mib:0}}]};
  const html = renderToStaticMarkup(React.createElement(FleetAttention,{data,scaling,settings:{percent:90,held:true,health:true}}));
  assert.doesNotMatch(html,/2 held|Zero shared budget for disk/);
  assert.match(html,/Zero shared budget for runner slots/);
  assert.match(html,/Runner filesystem availability unknown or incomplete on 1 of 1/);
});

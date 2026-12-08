import test from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";

test("Management and ServerCard expose operator metadata editing and safe controller decommission separately from host identity", async () => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false }, appType: "custom" });
  try {
    const { Management } = await server.ssrLoadModule("/src/management.jsx");
    const { ServerCard } = await server.ssrLoadModule("/src/servers.jsx");
    const { validateOverview } = await server.ssrLoadModule("/src/client.js");

    const now = "2026-12-07T12:00:00Z";
    const overview = {
      mode: "experimental-ledger",
      management_enabled: true,
      policy_revision: "a".repeat(64),
      experimental_provisioning_enabled: false,
      admission_ready: false,
      epoch: 1,
      immutable_execution_plans: 0,
      legacy_unplanned_reservations: 0,
      legacy_source_preparations: 0,
      observed_at: now,
      global: { budget: { cpu_millis: 8000, ram_mib: 16384, disk_mib: 0, runners: 4 }, allocated: { cpu_millis: 0, ram_mib: 0, disk_mib: 0, runners: 0 } },
      hosts: [
        {
          id: "srv-a",
          mode: "disabled",
          backend_binding_status: "unbound",
          last_observed_healthy: false,
          observation_fresh: true,
          observed_at: now,
          new_claims_paused: true,
          metadata: { label: "Rack 2", notes: "Linux builds", eligible_groups: ["linux-small"] },
          budget: { cpu_millis: 4000, ram_mib: 8192, disk_mib: 0, runners: 2 },
          allocated: { cpu_millis: 0, ram_mib: 0, disk_mib: 0, runners: 0 },
        },
        {
          id: "srv-b",
          mode: "disabled",
          backend_binding_status: "unbound",
          last_observed_healthy: false,
          observation_fresh: true,
          observed_at: now,
          new_claims_paused: true,
          budget: { cpu_millis: 4000, ram_mib: 8192, disk_mib: 0, runners: 2 },
          allocated: { cpu_millis: 0, ram_mib: 0, disk_mib: 0, runners: 0 },
        },
      ],
      pools: [],
      states: {},
      events: [],
    };
    assert.ok(validateOverview(overview));

    const cardHTML = renderToStaticMarkup(React.createElement(ServerCard, {
      host: overview.hosts[0],
      readUsage: () => Promise.resolve([]),
    }));
    assert.match(cardHTML, /srv-a · Rack 2/);
    assert.match(cardHTML, /Operator notes: Linux builds/);
    assert.match(cardHTML, /Eligible groups: <code>linux-small<\/code>/);

    const mgmtHTML = renderToStaticMarkup(React.createElement(Management, {
      data: overview,
      refresh: () => Promise.resolve(),
    }));
    assert.match(mgmtHTML, /Server metadata &amp; group eligibility/);
    assert.match(mgmtHTML, /Decommission server from controller/);
  } finally {
    await server.close();
  }
});

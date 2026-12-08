import test from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";

test("ScalingLimitsSummary displays desired controller policy vs effective upstream GARM settings and over-limit holds", async () => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false }, appType: "custom" });
  try {
    const { ScalingLimitsSummary } = await server.ssrLoadModule("/src/scaling-limits.jsx");
    const { validateProfilesList } = await server.ssrLoadModule("/src/profiles-client.js");

    assert.ok(validateProfilesList({
      profiles: [{
        name: "linux-small",
        cpu_millis: 2000,
        ram_mib: 4096,
        disk_mib: 10240,
        created_at: "2026-12-07T12:00:00Z",
        updated_at: "2026-12-07T12:00:00Z",
        retired: true,
        retired_reason: "replaced by v2",
        referencing_pools: ["aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"],
        estimates: [],
      }],
    }));

    const html = renderToStaticMarkup(React.createElement(ScalingLimitsSummary, {
      initialView: {
        observed_at: "2026-12-07T12:00:00Z",
        policy_revision: "a".repeat(64),
        broker_policy_revision: 2,
        upstream_garm_available: true,
        unattributed_charged_runners: 1,
        policy_vs_upstream_notice: "Desired controller policy is separate from effective upstream Stock GARM settings.",
        lowering_cap_notice: "Lowering a cap blocks new placements without deleting active runners.",
        profile_change_notice: "Profile edits apply only to eligible new runners.",
        global: {
          id: "global",
          scope: "controller_policy",
          budget: { cpu_millis: 8000, ram_mib: 16384, disk_mib: 0, runners: 4 },
          allocated: { cpu_millis: 4000, ram_mib: 8192, disk_mib: 0, runners: 2 },
          over_limit_new_placements_stopped: false,
        },
        hosts: [{
          id: "srv-1",
          scope: "controller_policy",
          mode: "enabled",
          budget: { cpu_millis: 4000, ram_mib: 8192, disk_mib: 0, runners: 1 },
          allocated: { cpu_millis: 4000, ram_mib: 8192, disk_mib: 0, runners: 2 },
          over_limit_new_placements_stopped: true,
        }],
        repositories: [{
          repository_id: "11111111-2222-4333-8444-555555555555",
          owner: "acme",
          name: "app",
          controller_weight: 3,
          controller_max_runners: 1,
          live_allocated_runners: 2,
          charge_attribution: "incomplete",
          over_limit_new_placements_stopped: true,
          upstream_pool_balancing_type: "pack",
          pools: [{
            pool_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            repository_id: "11111111-2222-4333-8444-555555555555",
            controller_max_runners: 1,
            controller_warm_idle: 0,
            live_allocated_runners: 2,
            over_limit_new_placements_stopped: true,
            size_profile: "linux-small",
            size_profile_sequence: 4,
            upstream_state: "observed",
            upstream_garm: { source: "upstream_garm", enabled: true, max_runners: 5, min_idle_runners: 1, priority: 100 },
            upstream_differs_from_controller: true,
          }, {
            pool_id: "conflicting-pool",
            upstream_state: "ownership_conflict",
            placement_hold: "upstream_pool_ownership_conflict",
          }, {
            pool_id: "unobserved-pool",
            upstream_state: "not_observed",
          }, {
            pool_id: "held-pool",
            upstream_state: "observed",
            placement_hold: "future_hold",
          }, {
            pool_id: "prototype-hold-pool",
            upstream_state: "observed",
            placement_hold: "__proto__",
          }],
        }],
        groups: [{
          id: "linux-group",
          hosts: ["srv-1"],
          pools: ["aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"],
          controller_max_runners: 1,
          live_allocated_runners: 2,
          over_limit_new_placements_stopped: true,
        }],
        profiles: [],
      },
    }));
    assert.match(html, /Over limit — new placements stopped/);
    assert.match(html, /Differs from controller policy/);
    assert.match(html, /Weight 3 · Cap 1 runners/);
    assert.match(html, /max=5, min_idle=1, priority=100, enabled/);
    assert.match(html, /Size profile: <code>linux-small<\/code> \(rev 4\)/);
    assert.match(html, /Partial attribution/);
    assert.match(html, /pill amber">GARM pool ownership conflict/);
    assert.match(html, /pill amber">Upstream settings unverified/);
    assert.equal((html.match(/pill amber">Placement held/g) || []).length, 2);
    assert.doesNotMatch(html, /Within controller cap/);
    assert.match(html, /charged runners have unresolved repository ownership/);
  } finally {
    await server.close();
  }
});

import { test } from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";

test("HostPreflight renders independent Incus, ZFS witness, stock OpenZFS limitation, and monitor adoption honestly", async () => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false }, appType: "custom" });
  try {
    const { HostPreflight } = await server.ssrLoadModule("/src/incus-host-setup.jsx");

    // 1. Verified signed ZFS witness + adopted compatible monitor + configured Incus.
    const verifiedHTML = renderToStaticMarkup(React.createElement(HostPreflight, {
      incusState: "configured",
      rootDriver: "zfs",
      preflight: {
        incus: { state: "configured", category: "configured", reason_code: "configured_root", next_action: "preserve" },
        zfs: {
          state: "zfs_existing_exact_root",
          category: "configured",
          reason_code: "zfs_existing_exact_root",
          next_action: "preserve",
          configured_driver: "zfs",
          requested_driver: "zfs",
          inventory_verified: true,
          imported_pool_count: 1,
        },
        monitor: {
          state: "ready",
          category: "configured",
          reason_code: "ready",
          next_action: "preserve",
          adopted: true,
        },
      },
    }));
    assert.match(verifiedHTML, /Configured \(verified ZFS root\)/);
    assert.match(verifiedHTML, /Verified ZFS witness/);
    assert.match(verifiedHTML, /Authoritative read-only witness verified physical pool and dataset identity/);
    assert.match(verifiedHTML, /Verified imported pools/);
    assert.match(verifiedHTML, /<code>1<\/code>/);
    assert.match(verifiedHTML, /Compatible monitor adopted and bound to this exact host, boot, and enrollment/);
    assert.doesNotMatch(verifiedHTML, /Stock OpenZFS limitation/);

    // 2. Stock OpenZFS without witness: reports explicit limitation and withholds dir fallback.
    const stockLimitHTML = renderToStaticMarkup(React.createElement(HostPreflight, {
      incusState: "missing",
      rootDriver: "",
      preflight: {
        stock_dir_apply_withheld: true,
        incus: { state: "missing", category: "clean", reason_code: "clean_candidate", next_action: "review_stock_prerequisites" },
        zfs: {
          state: "observation_unavailable",
          category: "unknown",
          reason_code: "zfs_inventory_unverified",
          next_action: "review_zfs_without_stock_dir",
          requested_driver: "zfs",
          limitation: "stock_openzfs_no_safe_noload_topology_source",
        },
        monitor: {
          state: "ownership_mismatch",
          category: "foreign_conflicting",
          reason_code: "ownership_mismatch",
          next_action: "review_ownership",
        },
      },
    }));
    assert.match(stockLimitHTML, /Stock dir will not be used as a fallback/);
    assert.match(stockLimitHTML, /Stock OpenZFS limitation: stock OpenZFS 2\.2\.6 has no safe read-only no-load kernel source/);
    assert.match(stockLimitHTML, /Identity mismatch/);
    assert.match(stockLimitHTML, /Foreign or conflicting/);
    assert.doesNotMatch(stockLimitHTML, /Verified ZFS witness/);

    // 3. Foreign ZFS topology & untrusted backend text never leaked verbatim.
    const foreignHTML = renderToStaticMarkup(React.createElement(HostPreflight, {
      incusState: "configured",
      rootDriver: "zfs",
      preflight: {
        incus: { state: "configured", category: "untrusted-cat", reason_code: "secret-reason", next_action: "secret-action" },
        zfs: {
          state: "zfs_foreign_topology",
          category: "foreign_conflicting",
          reason_code: "secret-zfs-reason",
          next_action: "secret-zfs-action",
          limitation: "secret-limitation-text",
          inventory_verified: true,
          imported_pool_count: 2,
        },
        monitor: { state: "absent", category: "clean", reason_code: "absent", next_action: "review_install" },
      },
    }));
    assert.match(foreignHTML, /Foreign or conflicting ZFS topology/);
    assert.match(foreignHTML, /Absent/);
    assert.doesNotMatch(foreignHTML, /untrusted-cat|secret-reason|secret-action|secret-zfs|secret-limitation/);
  } finally {
    await server.close();
  }
});

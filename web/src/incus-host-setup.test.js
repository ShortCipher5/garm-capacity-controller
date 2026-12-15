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

    // 1b. Existing-host monitor adopted via independent commissioning (no prepared-image lineage).
    const existingAdoptedHTML = renderToStaticMarkup(React.createElement(HostPreflight, {
      incusState: "configured",
      rootDriver: "dir",
      preflight: {
        incus: { state: "configured", category: "configured", reason_code: "configured_root", next_action: "preserve" },
        zfs: { state: "stock_dir_existing", category: "configured", reason_code: "stock_dir_existing", next_action: "preserve" },
        monitor: {
          state: "ready", category: "configured", reason_code: "ready", next_action: "preserve",
          activation: "fixed_ssh_command", adopted: true, lineage: "existing_host",
        },
      },
    }));
    assert.match(existingAdoptedHTML, /Adopted \(existing host\)/);
    assert.match(existingAdoptedHTML, /Independently commissioned existing-host monitor adopted and bound to this exact machine, boot, Incus daemon, and disabled enrollment without prepared-image lineage/);
    assert.match(existingAdoptedHTML, /Existing configuration, active jobs and services are preserved/);

    // 1c. Existing-host monitor withheld: diagnostic only, exact external input explained.
    const existingWithheldHTML = renderToStaticMarkup(React.createElement(HostPreflight, {
      incusState: "manual_review",
      rootDriver: "dir",
      preflight: {
        incus: { state: "manual_review", category: "partial", reason_code: "retained_or_partial", next_action: "operator_review_no_setup_changes" },
        zfs: { state: "stock_dir_existing", category: "configured", reason_code: "stock_dir_existing", next_action: "preserve" },
        monitor: {
          state: "observation_unavailable", category: "unknown", reason_code: "monitor_observation_unavailable", next_action: "verify_evidence",
          lineage: "existing_host",
        },
      },
    }));
    assert.match(existingWithheldHTML, /Existing-host monitor adoption is withheld: verify the independently signed existing-host commissioning receipt/);
    assert.match(existingWithheldHTML, /Existing host configuration and services remain untouched/);

    const existingMismatchHTML = renderToStaticMarkup(React.createElement(HostPreflight, {
      incusState: "configured",
      rootDriver: "dir",
      preflight: {
        incus: { state: "configured", category: "configured", reason_code: "configured_root", next_action: "preserve" },
        monitor: {
          state: "ownership_mismatch", category: "foreign_conflicting", reason_code: "ownership_mismatch", next_action: "review_ownership",
          activation: "fixed_ssh_command", lineage: "existing_host",
        },
      },
    }));
    assert.match(existingMismatchHTML, /adoption was not recorded and the existing monitor was left unchanged/);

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

test("BridgePackage renders frozen effect summary before approval and vetted pre-effect refusal codes", async () => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false }, appType: "custom" });
  try {
    const { BridgePackage } = await server.ssrLoadModule("/src/incus-host-setup.jsx");
    const target = { target_id: "edge-1", bridge_apply_configured: true };
    const now = Date.now();
    const archiveSHA = "a".repeat(64);
    const plan = {
      target,
      version: "2.91-1",
      architecture: "amd64",
      digest: "b".repeat(64),
      effectSummary: { archiveSHA256: archiveSHA, files: 3, dirs: 2, symlinks: 1, conffiles: 0, dependencies: 1 },
      expiresAt: now + 60000,
      startedAt: { monotonic: performance.now(), wall: now },
      receivedAt: { monotonic: performance.now(), wall: now },
      remainingMs: 60000,
    };
    const planHTML = renderToStaticMarkup(React.createElement(BridgePackage, {
      target, plan, refusalCode: null, busy: false, blocked: false, status: null, approved: false,
      onApprove: () => {}, onSend: () => {},
    }));
    assert.match(planHTML, /Reviewed archive SHA-256/);
    assert.match(planHTML, new RegExp(archiveSHA));
    assert.match(planHTML, /3 file\(s\), 2 directorie\(s\), 1 symlink\(s\), 0 conffile\(s\), 1 declared dependency clause\(s\)/);
    assert.match(planHTML, /Zero maintainer scripts, zero service actions, and zero explicit triggers verified/);

    const refusalHTML = renderToStaticMarkup(React.createElement(BridgePackage, {
      target, plan: null, refusalCode: "maintainer_scripts_require_confined_runtime",
      busy: false, blocked: false, status: null, approved: false, onApprove: () => {}, onSend: () => {},
    }));
    assert.match(refusalHTML, /Pre-effect refusal: this Debian package ships maintainer scripts/);
    assert.doesNotMatch(refusalHTML, /Install reviewed bridge package/);

    const untrustedRefusalHTML = renderToStaticMarkup(React.createElement(BridgePackage, {
      target, plan: null, refusalCode: "untrusted-raw-code",
      busy: false, blocked: false, status: null, approved: false, onApprove: () => {}, onSend: () => {},
    }));
    assert.doesNotMatch(untrustedRefusalHTML, /untrusted-raw-code/);
  } finally {
    await server.close();
  }
});

test("ReviewedRepositoryOrigin renders immutable numeric GitHub identity, receipt next step, and graceful stock GARM 501 fallback", async () => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false }, appType: "custom" });
  try {
    const { ReviewedRepositoryOrigin } = await server.ssrLoadModule("/src/incus-host-setup.jsx");
    const target = { target_id: "edge-1", repository_origin_target: "edge-1" };
    const now = Date.now();
    const initialReview = {
      bound: target,
      token: "c".repeat(64),
      originRequestID: "11111111-2222-4333-8444-555555555555",
      githubID: 901234,
      githubOwnerID: 4200,
      owner: "fixture-org",
      name: "fixture-repo",
      credentialName: "github-app-cred",
      credentialID: 7,
      credentialRevision: "rev-2026-01",
      forgeEndpoint: "github.com",
      expiresAt: now + 60000,
      startedAt: { monotonic: performance.now(), wall: now },
      receivedAt: { monotonic: performance.now(), wall: now },
      remainingMs: 60000,
    };

    // 1. Compatible origin review shows numeric GitHub IDs, credential revision, and dormant default.
    const reviewHTML = renderToStaticMarkup(React.createElement(ReviewedRepositoryOrigin, {
      target, blocked: false, attempt: null, onAttempt: () => {}, initialReview,
    }));
    assert.match(reviewHTML, /Immutable numeric GitHub repository ID/);
    assert.match(reviewHTML, /<code>901234<\/code>/);
    assert.match(reviewHTML, /<code>4200<\/code>/);
    assert.match(reviewHTML, /rev-2026-01/);
    assert.match(reviewHTML, /dormant\/disabled by default/);

    // 2. Stock GARM v0.2.2 graceful 501 manual administration notice.
    const unsupportedHTML = renderToStaticMarkup(React.createElement(ReviewedRepositoryOrigin, {
      target, blocked: false, attempt: null, onAttempt: () => {}, initialUnsupported: true,
    }));
    assert.match(unsupportedHTML, /Automatic new-repository registration is unavailable on stock GARM v0\.2\.2/);
    assert.match(unsupportedHTML, /manual creation and pasted UUIDs do not create an automatic controller receipt/);

    // 3. Confirmed original receipt shows repository UUID + next step (disabled Stock pool staging).
    const recordedHTML = renderToStaticMarkup(React.createElement(ReviewedRepositoryOrigin, {
      target, blocked: false,
      attempt: {
        stage: "recorded",
        repositoryID: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        originRequestID: "11111111-2222-4333-8444-555555555555",
        githubID: 901234,
        githubOwnerID: 4200,
        owner: "fixture-org",
        name: "fixture-repo",
        forgeEndpoint: "github.com",
      },
      onAttempt: () => {},
    }));
    assert.match(recordedHTML, /Original repository acknowledgment verified/);
    assert.match(recordedHTML, /stage a disabled Stock pool/);
    assert.match(recordedHTML, /aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/);

    // 4. Ambiguous / held attempt directs to read-only receipt recovery without retry.
    const heldHTML = renderToStaticMarkup(React.createElement(ReviewedRepositoryOrigin, {
      target, blocked: false, attempt: { stage: "unknown" }, onAttempt: () => {},
    }));
    assert.match(heldHTML, /held for read-only receipt recovery\. No retry was sent\./);
  } finally {
    await server.close();
  }
});

test("BridgePackage surfaces confined Debian 13 closure packages, scripts, and pinned triggers", async () => {
  const server = await createServer({ server: { middlewareMode: true, hmr: false }, appType: "custom" });
  try {
    const { BridgePackage } = await server.ssrLoadModule("/src/incus-host-setup.jsx");
    const target = { target_id: "deb13-edge", bridge_apply_configured: true };
    const now = Date.now();
    const plan = {
      target,
      version: "2.91-1+deb13u2",
      architecture: "amd64",
      digest: "d".repeat(64),
      effectSummary: {
        archiveSHA256: "e".repeat(64),
        files: 4, dirs: 3, symlinks: 0, conffiles: 0, dependencies: 2,
        closurePackages: ["libnetfilter-conntrack3=1.1.0-1", "dnsmasq-base=2.91-1+deb13u2"],
        confinedScripts: ["dnsmasq-base:postinst"],
        confinedTriggers: ["file_interest:/usr/share/man"],
      },
      expiresAt: now + 60000,
      startedAt: { monotonic: performance.now(), wall: now },
      receivedAt: { monotonic: performance.now(), wall: now },
      remainingMs: 60000,
    };
    const html = renderToStaticMarkup(React.createElement(BridgePackage, {
      target, plan, refusalCode: null, busy: false, blocked: false, status: null, approved: false,
      onApprove: () => {}, onSend: () => {},
    }));
    assert.match(html, /Ordered package closure/);
    assert.match(html, /libnetfilter-conntrack3=1\.1\.0-1, dnsmasq-base=2\.91-1\+deb13u2/);
    assert.match(html, /dnsmasq-base:postinst, file_interest:\/usr\/share\/man/);
    assert.match(html, /zero unpinned scripts/);
  } finally {
    await server.close();
  }
});

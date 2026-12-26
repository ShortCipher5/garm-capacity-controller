import {matchingSetup, setupProgress} from "./ssh-journey.js";
import {dependencyChanges} from "./server-rehearsal.js";
import {matchesHandoff, useRepositorySelection} from "./repository-selection.jsx";
import React, {useEffect, useMemo, useRef, useState} from "react";

const states = {
  missing: "Incus is absent. Install the Debian 13 Incus package and dependencies, then initialize only if the new daemon is pristine.",
  pristine: "Incus is installed but unconfigured. Minimal initialization uses the local defaults. Verify the resulting storage and runner networking after setup.",
  pristine_missing_dnsmasq: "Incus is installed but unconfigured. The managed bridge needs dnsmasq, which is not available on the supported system path. No setup change is offered from this inspection.",
  configured: "An existing default profile has a working root storage pool. Preserve this installation; no change is offered.",
  manual_review: "Existing or partial host state was detected. No automatic change is offered. Check the daemon, pool, profile and previous installation before continuing.",
  unsupported: "OS, init system or Incus major version is outside this recipe. No automatic change is offered."
};
const cleanBaselineSummary = {
  missing:"Prepared Incus was not found. This clean-image route does not install packages. Recheck the supported image before continuing.",
  pristine:"Incus is present and pristine on this prepared host. Initialization requires its own current review and approval.",
  pristine_missing_dnsmasq:"The prepared host is missing a bridge prerequisite. Guided clean initialization is not offered; review the existing state separately.",
  configured:"Incus is already configured. Preserve this installation; this clean-image route will not initialize it again.",
  manual_review:"Existing, partial or uncertain Incus state was observed. Preserve it and review the host manually.",
  unsupported:"This host does not match the supported clean baseline. Preserve it; guided initialization is not offered.",
};
const setupReviewLimitMs = 5 * 60 * 1000;
const unresolvedHoldCode = "unresolved_installation_hold";
const holdMessage = "Installation on hold: an earlier installation outcome is unknown. You can inspect this host, but inspection does not clear the hold. Contact the operator before trying again.";

const canApplyState = state=>state==="missing" || state==="pristine";
const validReviewDigest = digest=>typeof digest==="string" && /^[a-f0-9]{64}$/.test(digest);
const validDebianVersion = version=>typeof version==="string" && /^[0-9][0-9A-Za-z.+:~\-]{0,127}$/.test(version);

function installationStatus(target) {
  if (target.running===true) return "Running — setup activity is in progress.";
  if (target.unresolved_installation_hold===true) return "Held — not safe to retry.";
  if(target.last_attempt?.status==="" && target.last_attempt?.target_id==="" && target.last_attempt?.review_digest==="")return "None recorded.";
  switch (target.last_attempt?.status) {
    case "verified": return "Verified — previous setup finished; inspect this host to verify its current state.";
    case "unknown": return "Unknown — setup may have changed the host. Reload the journal and inspect before considering further work.";
    case "changed": return "Stopped — the host changed since review. Inspect it again.";
    case "preserved": return "Stopped without changing the existing Incus setup.";
    case "refused": return "Stopped — the host did not qualify for the reviewed recipe.";
    default: return target.last_attempt?"Unverified — the recorded outcome is not recognized.":"None recorded.";
  }
}

const receiptLabels={
  verified:"Verified", changed:"Host changed", refused:"Refused", unknown:"Unresolved"
};
function AttemptHistory({target}) {
  const rows=target.recent_attempts;
  if(!Array.isArray(rows)||!rows.length)return null;
  const latest=target.last_attempt;
  if(rows.length>8 || rows.some(row=>row?.target_id!==target.target_id ||
      !validReviewDigest(row.review_digest) || typeof row.status!=="string" ||
      !Object.hasOwn(receiptLabels,row.status)) || latest?.target_id!==target.target_id ||
      latest.review_digest!==rows[0].review_digest || latest.status!==rows[0].status)
    return <p>Installation history could not be matched. Reload status and confirm the original receipt.</p>;
  return <details>
    <summary>Recent Incus installation attempts ({rows.length})</summary>
    <p>Up to eight attempts, newest first. Compare the review digest with the original request. Bridge packages have separate receipts.</p>
    <ol>{rows.map((row,i)=><li key={i}>{receiptLabels[row.status]} · <code>{row.review_digest}</code></li>)}</ol>
  </details>;
}

function platformObservation(report) {
  const reason=report.incus_preflight_reason;
  if(report.state==="unsupported"){
    if(reason==="unsupported_platform")return "Debian 13 or systemd check failed. Ask the administrator to verify the OS and init system.";
    if(reason==="unsupported_daemon_version")return "Debian 13 and systemd checks passed. The daemon version is unsupported.";
  }
  const evidence={missing:"clean_candidate", configured:"configured_preserve", pristine:"ready_for_initialization", pristine_missing_dnsmasq:"bridge_prerequisite_missing"};
  return Object.hasOwn(evidence,report.state)&&evidence[report.state]===reason
    ? "Debian 13 and systemd checks passed."
    : "OS and init system unconfirmed. Verify them with the host administrator.";
}

function HardwareGuide() {
  return <p><a href="#ssh-inventory" onClick={event=>{
    if(event.altKey||event.ctrlKey||event.metaKey||event.shiftKey)return;
    const panel=document.getElementById("ssh-inventory");
    if(panel instanceof HTMLDetailsElement)panel.open=true;
  }}>Inspect CPU, memory and root disk over SSH</a> with the restricted inventory role. Match the destination and host key independently. Reserve host overhead and verify the Incus storage pool separately before budgeting.</p>;
}

const workflowSteps=[
  ["verify","Host verification"],
  ["prerequisites","Package and setup prerequisites"],
  ["enrollment","Host enrollment"],
  ["linkage","Repository and pool linkage"],
];
const workflowStates={
  not_configured:"Not configured.",
  review_required:"Stopped for review.",
  verified:"Verified.",
  awaiting_approval:"Awaiting explicit approval.",
  pending:"Pending; completion is not verified.",
  held:"Held; do not retry until resolved.",
  failed:"Failed; inspect status before continuing.",
  complete:"Complete.",
};

function SetupWorkflow({workflow,matched=false}) {
  if(!workflow || typeof workflow!=="object" || Array.isArray(workflow))return null;
  // This endpoint can verify a connector, never the enrollment itself.
  const blocked=["held","pending","failed"].includes(workflow.prerequisites?.state);
  const next=blocked?workflowSteps[1]
    : workflow.verify?.state!=="verified"?workflowSteps[0]
    : matched?workflowSteps[2]:workflowSteps[1];
  const guidance={
    verify:"Check the pinned target and inspect without installing.",
    prerequisites:blocked
      ? "Reload status and check the previous operation before continuing."
      : "Review package and connector requirements with the host operator. Preserve an existing installation.",
    enrollment:"Check discovery and existing disabled enrollment before requesting any change.",
  };
  return <><h5>Reported setup progress</h5>
    <p><strong>Resume at {next[1]}</strong> · {guidance[next[0]]} Resolve held or uncertain operations from their original receipts first.</p>
    <p>These are separate checks. This status does not authorize host changes, repository links or placement.</p>
    <dl>{workflowSteps.map(([key,label])=>{
      const state=Object.hasOwn(workflow,key)?workflow[key]?.state:undefined;
      // Only fixed UI labels are rendered; never echo backend detail that
      // might carry command output or sensitive connection information.
      const status=key==="enrollment" && ["verified","complete"].includes(state)
        ? "Connector check only. Verify disabled enrollment separately."
        : typeof state==="string" && Object.hasOwn(workflowStates,state)?workflowStates[state]:"Not reported.";
      return <React.Fragment key={key}><dt>{label}</dt><dd>{status}</dd></React.Fragment>;
    })}</dl></>;
}

const preflightCommon = {
  not_requested:["Not requested","This check was not configured for this inspection. No action was taken."],
  observation_unavailable:["Unknown","The check could not be verified. Keep the current setup unchanged until it is reviewed."],
};
const incusPreflight = {
  missing:["Absent","Incus was not found. Review the separate installation plan if one is offered."],
  pristine:["Partial","Incus is installed but not initialized. Any initialization requires a separate reviewed change."],
  pristine_missing_dnsmasq:["Partial","Incus is not initialized and its bridge prerequisite is missing. Review that prerequisite separately."],
  configured:["Ready for review","An existing Incus installation was observed. Preserve it; check the connector separately."],
  manual_review:["Partial or existing configuration","Preserve the existing state and review it manually before any change."],
  unsupported:["Unsupported for this recipe","Do not apply the guided recipe to this host."],
};
const incusPartialReasons = {
  daemon_inactive:"Incus was observed, but its local daemon is inactive. Preserve the current setup and review the service.",
  daemon_unavailable:"The Incus daemon could not be verified. Preserve the current setup and review it manually.",
  local_inventory_unknown:"The local package inventory could not be verified. Check it separately without changing the host.",
  bridge_prerequisite_unverified:"The bridge prerequisite could not be verified. Check it before reviewing initialization.",
  no_supported_package_candidate:"The inspection could not find a supported Incus package candidate. Keep the host unchanged.",
};
const zfsPreflight = {
  stock_dir_existing:["Existing stock dir storage","Preserve the observed dir pool. It is not evidence that ZFS is absent or qualified."],
  stock_dir_separate_lane:["Stock dir review only","Stock dir and guarded ZFS are separate. This result does not verify ZFS or authorize a storage change."],
  wrong_driver:["Different storage driver","The observed root driver does not match the requested driver. Preserve it and review storage separately; no conversion is offered."],
  uncertain_topology:["Partial or unverified topology","The inspection could not establish the requested ZFS topology. Preserve the host and review storage separately."],
  zfs_no_tools_or_pools:["Clean (ZFS absent)","Verified read-only ZFS witness found no ZFS tools or imported pools. Prepare ZFS storage separately; Stock dir will not be substituted."],
  zfs_existing_exact_root:["Configured (verified ZFS root)","Verified read-only ZFS witness matched the expected physical pool and dataset identity. Preserve this storage; this alone does not qualify Tier 1 scaling."],
  zfs_tools_only:["Partial (ZFS tools only)","ZFS userspace tools were observed without an imported pool. Preserve the host and review ZFS pool provisioning separately."],
  zfs_tools_only_no_pools:["Partial (ZFS tools only)","ZFS userspace tools were observed with zero imported pools. Preserve the host and review ZFS pool provisioning separately."],
  zfs_existing_pool_not_bound:["Partial (ZFS pool not bound)","An imported ZFS pool was verified, but Incus is not bound to it. Preserve existing pools and review storage linkage separately."],
  zfs_existing_unreviewed:["Partial (unreviewed ZFS pool)","Imported ZFS storage was observed without a matching expected GUID pin. Preserve existing pools and review topology manually."],
  zfs_partial_or_importable:["Partial or importable ZFS topology","Partial or importable ZFS storage was observed. Preserve storage; discovery never imports, loads, or reformats pools."],
  zfs_partial_or_uncertain:["Partial or uncertain ZFS topology","Partial or uncertain ZFS state was observed. Preserve storage and review manually before any change."],
  zfs_foreign_topology:["Foreign or conflicting ZFS topology","Imported ZFS pools do not match the expected pool or dataset identity. Preserve foreign storage; no automatic change is offered."],
  zfs_root_binding_conflict:["Foreign or conflicting ZFS root binding","Incus root storage conflicts with the verified physical ZFS pool and dataset identity. Preserve the host and resolve manually."],
};
const preflightCategories = {
  clean:"Clean",
  configured:"Configured",
  partial:"Partial",
  foreign_conflicting:"Foreign or conflicting",
  unknown:"Unknown",
  not_requested:"Not requested",
};
const zfsLimitationMessage = "Stock OpenZFS limitation: stock OpenZFS 2.2.6 has no safe read-only no-load kernel source for authoritative pool and dataset GUIDs. Unverified ZFS stays unknown and manual; Stock dir is never substituted.";
const monitorPreflight = {
  absent:["Absent","The host monitor was not observed. Review monitor setup separately if you want health collection."],
  installed_inactive:["Partial","The monitor is installed but inactive. Review its local service state before starting or changing it."],
  installed_not_enrolled:["Partial","The monitor is installed, but enrollment is not verified. Review enrollment separately."],
  installed_health_unknown:["Unknown","The monitor is installed, but current health could not be verified. Check the enrolled source before relying on it."],
  stale:["Stale","Monitor observations are no longer current. Verify collection and wait for a fresh report before relying on them."],
  ownership_mismatch:["Identity mismatch","Preserve the existing service. Review which host owns the monitor enrollment before making changes."],
  ready:["Ready for review","Current monitor signals were observed for this host. This alone does not enable placement."],
};
function observedMonitorArtifact(signal) {
  const hint=signal.artifact_hint;
  return signal.state==="observation_unavailable" && signal.reason_code==="monitor_artifact_present_unverified" &&
    hint && typeof hint==="object" && !Array.isArray(hint) && Object.keys(hint).length===2 &&
    Object.hasOwn(hint,"state") && hint.state==="present_unverified" &&
    Object.hasOwn(hint,"collector") && hint.collector==="capacity-host-inventory/garm-host-pressure-v1";
}
const unreportedPreflight = ["Not reported","This inspection does not report this check. Its state is unknown."];
const unfamiliarPreflight = ["Unknown","The inspection did not return a recognized result. Review it separately before any change."];
function preflightRow(preflight, key, states, incusState) {
  if(!preflight || typeof preflight!=="object" || Array.isArray(preflight) || !Object.hasOwn(preflight,key)) {
    // Old gateways still provide the explicit existing Incus report. Never
    // infer ZFS or monitor readiness from Incus or a root driver name.
    return key==="incus" && Object.hasOwn(states,incusState) ? states[incusState] : unreportedPreflight;
  }
  const signal=preflight[key];
  if(!signal || typeof signal!=="object" || Array.isArray(signal) || typeof signal.state!=="string")return unfamiliarPreflight;
  if(key==="monitor" && observedMonitorArtifact(signal))return ["Unverified",
    "A collector executable was observed. Its identity, enrollment and health were not verified. Review its wiring separately."];
  if(key==="monitor" && signal.lineage==="existing_host") {
    const existingRow=Object.hasOwn(states,signal.state)?states[signal.state]:unfamiliarPreflight;
    if(signal.state==="ready" && signal.adopted===true) {
      return ["Adopted (existing host)", existingRow[1]+" Independently commissioned existing-host monitor adopted and bound to this exact machine, boot, Incus daemon, and disabled enrollment without prepared-image lineage. Existing configuration, active jobs and services are preserved; host revocation or re-enrollment revokes adoption automatically."];
    }
    if(signal.state==="observation_unavailable" || signal.state==="unknown") {
      return [existingRow[0], "Existing-host monitor adoption is withheld: verify the independently signed existing-host commissioning receipt, active disabled enrollment, dedicated observer timestamp role, and restricted inventory probe. Existing host configuration and services remain untouched."];
    }
    if(signal.state==="ownership_mismatch") {
      return [existingRow[0], existingRow[1]+" The existing-host commissioning contract, machine/boot identity, artifact or enrollment does not match; adoption was not recorded and the existing monitor was left unchanged."];
    }
    return [existingRow[0], existingRow[1]+" Existing-host diagnostic only: no monitor adoption is recorded until live enrollment and observer checks pass."];
  }
  if(Object.hasOwn(preflightCommon,signal.state))return preflightCommon[signal.state];
  if(key==="incus" && signal.state!==incusState)return unfamiliarPreflight;
  const row=Object.hasOwn(states,signal.state)?states[signal.state]:unfamiliarPreflight;
  if(key==="incus" && signal.state==="manual_review" && typeof signal.reason_code==="string" &&
    Object.hasOwn(incusPartialReasons,signal.reason_code))return [row[0],incusPartialReasons[signal.reason_code]];
  if(key==="monitor" && signal.state==="ready" && signal.adopted===true) {
    return [row[0], row[1]+" Compatible monitor adopted and bound to this exact host, boot, and enrollment; host revocation or re-enrollment revokes adoption automatically."];
  }
  return row;
}

function preflightCategoryLabel(preflight, key) {
  const cat = preflight && typeof preflight==="object" && !Array.isArray(preflight) && Object.hasOwn(preflight,key)
    ? preflight[key]?.category : undefined;
  return typeof cat==="string" && Object.hasOwn(preflightCategories,cat) ? preflightCategories[cat] : null;
}

const passiveTools={
  present:"Both local zfs and zpool tools were observed.",
  absent:"Neither local zfs nor zpool tool was observed.",
  partial:"Only one of the local zfs and zpool tools was observed.",
  unknown:"Tool presence could not be verified.",
};
const passiveModule={
  loaded:"Kernel module observed loaded.",
  unloaded:"Kernel module not observed loaded.",
  unknown:"Kernel module state could not be verified.",
};
const passiveStorageFields=["tools","module","imported","importables","incus_reobserved"];

function readPassiveStorage(preflight,incusState,rootDriver) {
  const zfs=preflight?.zfs;
  if(!zfs || typeof zfs!=="object" || Array.isArray(zfs) || !Object.hasOwn(zfs,"passive_storage"))return undefined;
  const raw=zfs.passive_storage;
  if(!raw || typeof raw!=="object" || Array.isArray(raw) ||
      Object.keys(raw).length!==passiveStorageFields.length || !passiveStorageFields.every(key=>Object.hasOwn(raw,key)) ||
      !["observation_unavailable","wrong_driver","uncertain_topology"].includes(zfs.state) ||
      preflight.incus?.state!==incusState || !Object.hasOwn(incusPreflight,incusState) ||
      typeof raw.tools!=="string" || !Object.hasOwn(passiveTools,raw.tools) ||
      typeof raw.module!=="string" || !Object.hasOwn(passiveModule,raw.module) ||
      raw.imported!=="unavailable" || raw.importables!=="not_observed" ||
      raw.incus_reobserved!==(incusState==="configured"))return null;
  const driver=zfs.configured_driver;
  if((driver!==undefined && (typeof driver!=="string" || !/^[a-z][a-z0-9-]{0,31}$/.test(driver))) ||
      (driver!==undefined && rootDriver!==undefined && driver!==rootDriver))return null;
  return {tools:passiveTools[raw.tools],module:passiveModule[raw.module],root:raw.incus_reobserved
    ? "Existing Incus root was re-observed during the passive check."
    : "No existing Incus root was re-observed in this check.",
    driver:raw.incus_reobserved && (driver==="dir"||driver==="zfs") ? driver : null};
}

function readConfiguredZFSSource(zfs,evidence,rootDriver) {
  if(evidence?.driver!=="zfs" || rootDriver!=="zfs" || zfs.requested_driver!=="zfs" ||
      zfs.state!=="observation_unavailable" || zfs.reason_code!=="zfs_topology_not_observed" ||
      !Object.hasOwn(zfs,"configured_zfs"))return null;
  const raw=zfs.configured_zfs;
  if(!raw || typeof raw!=="object" || Array.isArray(raw) || Object.keys(raw).length!==2 ||
      !Object.hasOwn(raw,"incus_root_pool") || !Object.hasOwn(raw,"configured_zfs_source"))return null;
  const {incus_root_pool:pool,configured_zfs_source:source}=raw;
  const validPool=name=>typeof name==="string" && /^[A-Za-z][A-Za-z0-9_.-]{0,62}$(?![\s\S])/.test(name);
  if(!validPool(pool) || typeof source!=="string" || source.length>256)return null;
  const [zpool,...parts]=source.split("/");
  if(!validPool(zpool) || !parts.every(part=>/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,62}$(?![\s\S])/.test(part)))return null;
  return {pool,source};
}

function PassiveZFSEvidence({preflight,incusState,rootDriver}) {
  const evidence=readPassiveStorage(preflight,incusState,rootDriver);
  if(evidence===undefined)return null;
  const configured=readConfiguredZFSSource(preflight.zfs,evidence,rootDriver);
  return <section aria-label="Passive ZFS evidence">
    <h6>Passive ZFS evidence</h6>
    {evidence ? <dl>
      <dt>ZFS userspace tools</dt><dd>{evidence.tools}</dd>
      <dt>ZFS kernel module</dt><dd>{evidence.module}</dd>
      <dt>Incus root storage</dt><dd>{evidence.root}{evidence.driver&&<> Driver: <code>{evidence.driver}</code>.</>}</dd>
    </dl> : <p>Passive evidence could not be verified. Do not rely on it for a storage decision.</p>}
    {configured&&<>
      <p>This is what Incus is configured to use. The physical ZFS pool and dataset were not verified.</p>
      <dl>
        <dt>Configured Incus root pool</dt><dd><code style={{overflowWrap:"anywhere",whiteSpace:"normal"}}>{configured.pool}</code></dd>
        <dt>Configured ZFS source</dt><dd><code style={{overflowWrap:"anywhere",whiteSpace:"normal"}}>{configured.source}</code></dd>
      </dl>
    </>}
    <p>Imported pool topology is unverified. Importable pools were not inspected. This does not qualify ZFS for guarded scaling or authorize changes.</p>
  </section>;
}

function VerifiedZFSWitness({preflight}) {
  const zfs=preflight?.zfs;
  if(!zfs || typeof zfs!=="object" || Array.isArray(zfs) || zfs.inventory_verified!==true ||
      !Object.hasOwn(zfsPreflight,zfs.state))return null;
  const count=Number.isSafeInteger(zfs.imported_pool_count) && zfs.imported_pool_count>=0 ? zfs.imported_pool_count : null;
  const driver=zfs.configured_driver==="dir"||zfs.configured_driver==="zfs" ? zfs.configured_driver : null;
  return <section aria-label="Verified ZFS witness">
    <h6>Verified ZFS witness</h6>
    <p>Authoritative read-only witness verified physical pool and dataset identity without loading, importing, migrating, or reformatting pools. No automatic storage change or Tier 1 scaling qualification is granted.</p>
    <dl>
      {count!==null&&<><dt>Verified imported pools</dt><dd><code>{count}</code></dd></>}
      {driver&&<><dt>Logical Incus root driver</dt><dd><code>{driver}</code></dd></>}
    </dl>
  </section>;
}

export function HostPreflight({preflight, incusState, rootDriver}) {
  /** @type {[string, string, Record<string, string[]>][]} */
  const rows=[["incus","Incus",incusPreflight],["zfs","ZFS",zfsPreflight],["monitor","Host monitor",monitorPreflight]];
  const stockZFSLimitation = preflight?.zfs?.limitation==="stock_openzfs_no_safe_noload_topology_source";
  return <section aria-label="Host preflight">
    <h5>Host preflight</h5>
    <p>Read-only observations for this pinned host. Inspection does not install, repair or qualify anything, and it does not enable placement.</p>
    {preflight?.stock_dir_apply_withheld===true&&<p>ZFS was requested. Guided ZFS setup is not offered, and Stock dir will not be used as a fallback. Review storage separately.</p>}
    {stockZFSLimitation&&<p>{zfsLimitationMessage}</p>}
    {preflight?.zfs?.limitation==="signed_zfs_witness_unavailable"&&<p>The commissioned signed ZFS witness did not provide current verified inventory. Physical pool and dataset identity are unknown.</p>}
    <dl>{rows.map(([key,label,states])=>{
      // Only fixed vetted labels are printed, never remote command output,
      // reason text, or action names supplied by the server response.
      const [state,next]=preflightRow(preflight,key,states,incusState);
      const category=preflightCategoryLabel(preflight,key);
      return <div key={key} role="group" aria-label={label}><dt>{label}</dt><dd><strong>{state}</strong>{category&&<> ({category})</>}</dd><dd>{next}</dd></div>;
    })}</dl>
    <VerifiedZFSWitness preflight={preflight} />
    <PassiveZFSEvidence preflight={preflight} incusState={incusState} rootDriver={rootDriver} />
  </section>;
}

function BridgeAPTHint({hint}) {
  if (!hint) return null;
  if (hint.status==="unverified_local_candidate" && typeof hint.version==="string" && typeof hint.architecture==="string") {
    return <p>Install-plan preview — not approved, not installed, not verified: a separately reviewed step would install exactly <code>dnsmasq-base {hint.version} ({hint.architecture})</code>, this host’s unverified local APT candidate, to satisfy the missing bridge prerequisite, then inspect again. Minimal initialization would still need its own review. No install is offered from this inspection.</p>;
  }
  if (hint.status==="additional_changes_require_review") {
    return <p>No install-plan preview: local APT did not resolve this as exactly one new install. Review the existing package state or additional changes separately; no guessed install or automatic repair is offered.</p>;
  }
  if (hint.status==="local_metadata_unavailable") {
    return <p>No install-plan preview: a comparable candidate could not be read from this host’s local APT metadata. No guessed install or automatic repair is offered.</p>;
  }
  return null;
}

function readBridgePreviewClock() {
  try {
    const monotonic=performance.now(), wall=Date.now();
    return Number.isFinite(monotonic)&&monotonic>=0&&monotonic<=Number.MAX_SAFE_INTEGER&&
      Number.isSafeInteger(wall)&&wall>0?{monotonic,wall}:null;
  }catch{return null;}
}

function bridgePreviewRemaining(preview, now, previous) {
  if (!now || now.monotonic<previous.monotonic || now.wall<previous.wall)return 0;
  return preview.remainingMs-Math.max(now.monotonic-preview.startedAt.monotonic,now.wall-preview.startedAt.wall);
}

function bridgePreviewFrom(data, startedAt) {
  const p=data.bridge_dependency_preview;
  if (!startedAt || data.report.state!=="pristine_missing_dnsmasq" || data.unresolved_installation_hold===true ||
      p?.status!=="verified_candidate_pending_package_state" || p.package!=="dnsmasq-base" ||
      !validDebianVersion(p.version) ||
      typeof p.architecture!=="string" || !/^[a-z0-9][a-z0-9-]{0,31}$/.test(p.architecture) ||
      !Number.isSafeInteger(p.remaining_ms) || p.remaining_ms<=0 || p.remaining_ms>120000)return null;
  // Both clocks debit the full request from the server's window. Some
  // monotonic clocks pause across OS sleep; wall time may jump or roll back.
  const receivedAt=readBridgePreviewClock();
  const preview={version:p.version,architecture:p.architecture,archiveVerified:p.archive_verified===true,
    remainingMs:p.remaining_ms,startedAt,receivedAt};
  return bridgePreviewRemaining(preview,receivedAt,startedAt)>0?preview:null;
}

const linkUUID = value => typeof value === "string" &&
  /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value) && value !== "00000000-0000-0000-0000-000000000000";
const linkUTC = value => typeof value === "string" &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value) ? Date.parse(value) : NaN;
const safeHostID = value => typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(value);
function safeLinkEndpoint(value) {
  if (typeof value !== "string" || value.length>300 ||
      !/^https:\/\/(?:[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9a-fA-F:]+\])(?::[0-9]{1,5})?\/?$/.test(value)) return false;
  try { return Boolean(new URL(value).hostname); } catch { return false; }
}
const linkScopes = ["repository", "pool", "group"];
const hasDormantLinkage = target => typeof target?.target_id === "string" &&
  /^[A-Za-z0-9_-]{1,64}$/.test(target.target_id) && target.dormant_linkage_target === target.target_id;

function readDormantLinkReview(value, target, startedAt) {
  if (!startedAt || value?.target !== target.target_id || value.status !== "reviewed_dormant_only" ||
      !validReviewDigest(value.review_token) || !safeHostID(value.host_id) || !safeLinkEndpoint(value.endpoint) || !Number.isSafeInteger(value.group_policy_revision) || value.group_policy_revision<0 ||
      !linkScopes.every(key=>linkUUID(value[key]))) return null;
  const expiresAt = linkUTC(value.expires_at), receivedAt = readBridgePreviewClock();
  if (!Number.isFinite(expiresAt)) return null;
  const review = { bound:target, token:value.review_token, expiresAt, hostID:value.host_id, endpoint:value.endpoint, revision:value.group_policy_revision,
    ...Object.fromEntries(linkScopes.map(key=>[key,value[key]])), startedAt, receivedAt,
    remainingMs:Math.min(expiresAt-startedAt.wall,120000) };
  return bridgePreviewRemaining(review,receivedAt,startedAt)>0 ? review : null;
}

function dormantLinkExpected(scope) {
  return {hostID:scope.hostID,endpoint:scope.endpoint,revision:scope.revision,
    ...Object.fromEntries(linkScopes.map(key=>[key,scope[key]]))};
}

function readDormantLinkReceipt(value, target, expected, historical) {
  if (value?.target !== target.target_id || value.status !== "historical_dormant_link" ||
      !safeHostID(value.host_id) || !safeLinkEndpoint(value.endpoint) ||
      !Number.isSafeInteger(value.group_policy_revision) || value.group_policy_revision<0 ||
      typeof value.needs_policy_review !== "boolean" || !Number.isFinite(linkUTC(value.recorded_at)) ||
      !linkScopes.every(key=>linkUUID(value[key]))) return null;
  const scope=dormantLinkExpected({...value,hostID:value.host_id,endpoint:value.endpoint,revision:value.group_policy_revision});
  if(expected && Object.keys(scope).some(key=>scope[key]!==expected[key])) return null;
  return {stage:"recorded",historical,expected:scope,...scope,needsPolicyReview:value.needs_policy_review,recordedAt:linkUTC(value.recorded_at)};
}

function DormantLinkScope({scope}) {
  return <dl>
    <dt>Enrolled host ID</dt><dd><code>{scope.hostID}</code></dd>
    <dt>Enrolled Incus endpoint</dt><dd><code>{scope.endpoint}</code></dd>
    <dt>Repository ID</dt><dd><code>{scope.repository}</code></dd>
    <dt>Pool ID</dt><dd><code>{scope.pool}</code></dd>
    <dt>Group ID</dt><dd><code>{scope.group}</code></dd>
    {scope.revision!==undefined&&<><dt>Reviewed group policy revision</dt><dd><code>{scope.revision}</code></dd></>}
  </dl>;
}

function DormantLinkage({target, blocked, attempt, onAttempt}) {
  const token=useRef(null), active=useRef(null), pageEpoch=useRef(0);
  const [review,setReview]=useState(null), [approved,setApproved]=useState(false);
  const [busy,setBusy]=useState(false), [message,setMessage]=useState("");
  useEffect(()=>{
    setBusy(false);setReview(null);setApproved(false);setMessage("");
    const restored=event=>{
      if (!event.persisted) return;
      pageEpoch.current++;
      setReview(null);setApproved(false);
    };
    window.addEventListener("pageshow",restored);
    return ()=>{
      active.current?.abort();active.current=null;
      if (token.current) token.current.value="";
      window.removeEventListener("pageshow",restored);
    };
  },[target]);
  const shown=review?.bound===target && !blocked && !attempt &&
    bridgePreviewRemaining(review,readBridgePreviewClock(),review.receivedAt)>0 ? review : null;
  useEffect(()=>{
    if (!review) return;
    let previous=review.receivedAt, timer;
    const check=()=>{
      clearTimeout(timer);
      const now=readBridgePreviewClock(), remaining=bridgePreviewRemaining(review,now,previous);
      if (remaining<=0) {
        setReview(current=>current===review?null:current);setApproved(false);
        setMessage("Dormant link review expired. Request a fresh review.");
        return;
      }
      previous=now;
      timer=setTimeout(check,Math.min(remaining,1000));
    };
    window.addEventListener("focus",check);document.addEventListener("visibilitychange",check);
    check();
    return ()=>{
      clearTimeout(timer);window.removeEventListener("focus",check);
      document.removeEventListener("visibilitychange",check);
    };
  },[review]);
  async function send(action) {
    const confirming=action==="confirm", reading=action==="status";
    if ((!reading&&(blocked||attempt)) || active.current || !hasDormantLinkage(target)) return;
    if (confirming && (!shown || !approved || bridgePreviewRemaining(
      shown,readBridgePreviewClock(),shown.receivedAt)<=0)) {
      setReview(null);setApproved(false);setMessage("Dormant link review expired. Request a fresh review.");
      return;
    }
    const credential=token.current.value.trim();
    token.current.value="";
    if (!validReviewDigest(credential)) {setMessage("Enter the separate management token for this action.");return;}
    const startedAt=readBridgePreviewClock(), epoch=pageEpoch.current;
    if (action==="review"&&!startedAt) {setReview(null);setApproved(false);setMessage("Cannot verify review time. No request was sent.");return;}
    const controller=new AbortController();
    active.current=controller;setBusy(true);setReview(null);setApproved(false);setMessage("");
    const timer=setTimeout(()=>controller.abort(),14000);
    const expected=confirming?dormantLinkExpected(shown):attempt?.expected;
    if (confirming) onAttempt(target.target_id,{stage:"pending",expected});
    try {
      const body=confirming ? {target:target.target_id,review_token:shown.token,confirm:true} : {target:target.target_id};
      const response=await fetch("/admin/api/v1/incus-setup/link/"+action,
        {method:"POST",signal:controller.signal,redirect:"error",cache:"no-store",credentials:"omit",
          headers:{Authorization:"Bearer "+credential,"Content-Type":"application/json",Accept:"application/json"},body:JSON.stringify(body)});
      const value=await response.json();
      if (active.current!==controller) return;
      if (confirming||reading) {
        if (confirming && response.status===409 && value?.status==="review_required") {
          onAttempt(target.target_id,null);
          setMessage("This review is no longer current. Request a fresh dormant link review.");
          return;
        }
        if (response.status!==200) throw Error("Dormant link result unavailable.");
        const receipt=readDormantLinkReceipt(value,target,expected,reading);
        if (!receipt) throw Error("Dormant link receipt did not match the review.");
        onAttempt(target.target_id,receipt);
        return;
      }
      if (epoch!==pageEpoch.current) {
        setMessage("Review was interrupted. No confirmation is available.");
        return;
      }
      const next=response.ok && readDormantLinkReview(value,target,startedAt);
      if (next) setReview(next);
      else setMessage("No current dormant link review was verified. No link was recorded.");
    } catch {
      if (active.current===controller) {
        if (confirming) onAttempt(target.target_id,{stage:"unknown",expected});
        else if(reading) setMessage("No matching historical dormant link receipt was verified. This does not establish that nothing changed; use read-only status for recovery.");
        else setMessage("The read-only dormant link review is unavailable. No confirmation was sent.");
      }
    } finally {
      clearTimeout(timer);
      if (active.current===controller) {active.current=null;setBusy(false);}
    }
  }
  return <section aria-label="Dormant repository and pool linkage">
    <h5>Dormant repository and pool linkage</h5>
    <p>Review the exact repository, pool and group for this pinned target. A confirmed dormant link does not enable the pool, start runners or grant placement.</p>
    {blocked && <p>New linkage is unavailable while this target is busy or its setup is held. Historical status is read-only.</p>}
    <label>Link management token <input type="password" autoComplete="off" spellCheck={false} ref={token} disabled={busy}/></label>
    <button type="button" disabled={busy} onClick={()=>send("status")}>Check historical dormant link without recording</button>
    {attempt?.stage==="recorded" ? <>
      <DormantLinkScope scope={attempt}/>
      <p role="status">{attempt.historical?"Historical dormant link recorded. This is not current membership or a confirmation retry. ":"Dormant link recorded. "}{attempt.needsPolicyReview
        ? "A separate group policy review is still required."
        : "The association was already in the reviewed group policy."} This did not enable placement.
        {" Recorded at "}<time dateTime={new Date(attempt.recordedAt).toISOString()}>{new Date(attempt.recordedAt).toLocaleString()}</time>.</p>
    </> : attempt ? <p role="status">{busy ? "Recording the reviewed dormant link…" :
      "The confirmation outcome is unknown. Check historical status without recording again. No retry was sent."}</p> : <>
      <button type="button" disabled={blocked||busy} onClick={()=>send("review")}>Review dormant link</button>
      {shown&&<>
        <DormantLinkScope scope={shown}/>
        <p>Review expires at <time dateTime={new Date(shown.expiresAt).toISOString()}>{new Date(shown.expiresAt).toLocaleTimeString()}</time>. No link has been recorded.</p>
        <label><input type="checkbox" checked={approved} disabled={busy} onChange={e=>setApproved(e.target.checked)}/> I confirm this exact dormant link only.</label>
        <button type="button" disabled={blocked||busy||!approved} onClick={()=>send("confirm")}>Record reviewed dormant link</button>
      </>}
    </>}
    {message&&<p role="status">{message}</p>}
  </section>;
}

const bridgeRefusalMessages = {
  maintainer_scripts_require_confined_runtime:"Pre-effect refusal: this Debian package ships maintainer scripts (such as postinst) requiring an audited confined script runtime. Prepare this host manually via Debian administration or use the Phase 1 clean image; no package write was started.",
  service_actions_unsupported:"Pre-effect refusal: this package includes systemd or init service units, which the bounded worker will not execute. Prepare this host manually or use the Phase 1 clean image.",
  transitive_triggers_require_reviewed_trigger_runtime:"Pre-effect refusal: this package activates dpkg triggers (such as man-db file interests) outside the bounded worker runtime. Prepare this host manually or use the Phase 1 clean image.",
  path_conflict_or_diversion_detected:"Pre-effect refusal: an existing file, package ownership conflict, or dpkg diversion was detected on a target path. Preserve the host and review manually.",
  unsatisfied_dependencies:"Pre-effect refusal: required package dependencies are not satisfied in the host dpkg database. Prepare prerequisites manually; no generic apt fallback is used.",
  prestate_drift_or_dirty_journal:"Pre-effect refusal: the host dpkg status drifted or an earlier journal or trigger queue is dirty. Inspect and resolve host package state before retrying.",
  existing_package_state_unsupported:"Pre-effect refusal: the package is already present or partially installed in dpkg status. Preserve the host and review manually.",
  unsupported_archive_compression_requires_pinned_decompressor:"Pre-effect refusal: unsupported archive compression member. Only uncompressed, gzip, xz, and zstd Debian members are supported.",
  unsupported_or_malformed_archive:"Pre-effect refusal: the pinned package archive failed structural or checksum verification before any host write.",
};

function readBridgeEffectSummary(raw) {
  if (!raw || typeof raw!=="object" || Array.isArray(raw)) return null;
  const nonNeg = v => Number.isSafeInteger(v) && v >= 0;
  const safeList = v => v === undefined || (Array.isArray(v) && v.length <= 32 && v.every(s => typeof s === "string" && s.length > 0 && s.length <= 160 && /^[A-Za-z0-9._:+=/~-]+$/.test(s)));
  if (!validReviewDigest(raw.archive_sha256) || raw.static_declarations_only !== false ||
      !nonNeg(raw.affected_file_count) || !nonNeg(raw.affected_dir_count) ||
      !nonNeg(raw.affected_symlink_count) || !nonNeg(raw.conffile_count) ||
      !nonNeg(raw.dependency_count) || !safeList(raw.closure_packages) ||
      !safeList(raw.confined_scripts) || !safeList(raw.confined_triggers)) return null;
  if ((raw.maintainer_scripts && raw.maintainer_scripts.length > 0) ||
      (raw.service_actions && raw.service_actions.length > 0) ||
      (raw.explicit_triggers && raw.explicit_triggers.length > 0)) return null;
  return {
    archiveSHA256: raw.archive_sha256,
    closurePackages: raw.closure_packages || [],
    confinedScripts: raw.confined_scripts || [],
    confinedTriggers: raw.confined_triggers || [],
    files: raw.affected_file_count,
    dirs: raw.affected_dir_count,
    symlinks: raw.affected_symlink_count,
    conffiles: raw.conffile_count,
    dependencies: raw.dependency_count,
  };
}

function readBridgePlan(plan, target, startedAt) {
  if (!startedAt || plan?.target_id!==target.target_id || plan.package!=="dnsmasq-base" || plan.architecture!=="amd64" ||
      !validDebianVersion(plan.version) || !validReviewDigest(plan.digest)) return null;
  const expiresAt=linkUTC(plan.expires_at), receivedAt=readBridgePreviewClock();
  if (!Number.isFinite(expiresAt)) return null;
  const effectSummary = plan.effect_summary !== undefined ? readBridgeEffectSummary(plan.effect_summary) : null;
  if (plan.effect_summary !== undefined && !effectSummary) return null;
  const review={ target, version:plan.version, architecture:plan.architecture, digest:plan.digest, effectSummary,
    expiresAt, startedAt, receivedAt, remainingMs:Math.min(expiresAt-startedAt.wall,120000) };
  return bridgePreviewRemaining(review,receivedAt,startedAt)>0 ? review : null;
}

export function BridgePackage({target, plan, refusalCode, busy, blocked, status, approved, onApprove, onSend}) {
  const current=plan?.target===target && !blocked && !status &&
    bridgePreviewRemaining(plan,readBridgePreviewClock(),plan.receivedAt)>0 ? plan : null;
  const refusalText=typeof refusalCode==="string" && Object.hasOwn(bridgeRefusalMessages,refusalCode)
    ? bridgeRefusalMessages[refusalCode] : null;
  return <section aria-label="Bridge package prerequisite">
    <h5>Bridge package prerequisite</h5>
    <p>Review the exact Debian <code>dnsmasq-base</code> package and its required package closure. Incus initialization and enrollment require separate reviews. Re-enter the Incus setup token for each request.</p>
    <button type="button" disabled={busy||blocked||Boolean(status)} onClick={()=>onSend("bridge_review")}>Review bridge package</button>
    {refusalText&&<p role="status">{refusalText}</p>}
    {current&&<>
      <p>Package awaiting approval: <code>dnsmasq-base {current.version} ({current.architecture})</code> for <code>{target.target_id}</code>. Nothing was installed. Review expires at <time dateTime={new Date(current.expiresAt).toISOString()}>{new Date(current.expiresAt).toLocaleTimeString()}</time>.</p>
      {current.effectSummary&&<dl>
        <dt>Reviewed archive SHA-256</dt><dd><code>{current.effectSummary.archiveSHA256}</code></dd>
        {current.effectSummary.closurePackages?.length>0&&<><dt>Ordered package closure</dt><dd><code>{current.effectSummary.closurePackages.join(", ")}</code></dd></>}
        <dt>Frozen payload scope</dt><dd>{current.effectSummary.files} file(s), {current.effectSummary.dirs} directorie(s), {current.effectSummary.symlinks} symlink(s), {current.effectSummary.conffiles} conffile(s), {current.effectSummary.dependencies} declared dependency clause(s).</dd>
        <dt>Confined execution checks</dt><dd>{current.effectSummary.confinedScripts?.length>0||current.effectSummary.confinedTriggers?.length>0
          ? <>Reviewed effects for <code>{[...current.effectSummary.confinedScripts,...current.effectSummary.confinedTriggers].join(", ")}</code>, with zero unpinned scripts. The worker rechecks the pinned tools, live dpkg prestate, diversions, and triggers under held locks.</>
          : "Zero maintainer scripts, zero service actions, and zero explicit triggers verified in archive; live dpkg prestate, locks, diversions, and file triggers are rechecked under held locks before any write."}</dd>
      </dl>}
      <label><input type="checkbox" checked={approved} disabled={busy} onChange={e=>onApprove(e.target.checked)}/> I approve this reviewed bridge package change on the pinned target.</label>
      <button type="button" disabled={busy||!approved} onClick={()=>onSend("bridge_apply")}>Install reviewed bridge package</button>
    </>}
    <button type="button" disabled={busy} onClick={()=>onSend("bridge_receipt")}>Check bridge package receipt without installing</button>
    {status&&<p role="status">{status==="verified"
      ? "Package operation closure verified. Reload target status, then inspect the host before a separate Incus setup review. Any reported installation hold still applies. Placement was not enabled."
      : "Package installation may be pending or its outcome is unknown. Check the receipt; do not replay the request."}</p>}
  </section>;
}

const hasRepoOrigin = target => typeof target?.target_id==="string" && /^[A-Za-z0-9_-]{1,64}$/.test(target.target_id) &&
  target.repository_origin_target===target.target_id;
const positiveInt = v => Number.isSafeInteger(v) && v > 0;
const safeGitHubSegment = v => typeof v==="string" && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/.test(v);

function readRepoOriginReview(value, target, startedAt) {
  if (!startedAt || value?.target!==target.target_id || value.status!=="reviewed_dormant_origin" ||
      !validReviewDigest(value.review_token) || !linkUUID(value.origin_request_id) ||
      !positiveInt(value.github_id) || !positiveInt(value.github_owner_id) ||
      !safeGitHubSegment(value.owner) || !safeGitHubSegment(value.name) ||
      !stockStageLabel(value.credential_name) || !positiveInt(value.credential_id) ||
      !stockStageLabel(value.forge_endpoint) ||
      (value.credential_revision!==undefined && !stockStageLabel(value.credential_revision))) return null;
  const expiresAt=linkUTC(value.expires_at), receivedAt=readBridgePreviewClock();
  if (!Number.isFinite(expiresAt)) return null;
  const reviewed={
    bound:target, token:value.review_token, originRequestID:value.origin_request_id,
    githubID:value.github_id, githubOwnerID:value.github_owner_id,
    owner:value.owner, name:value.name,
    credentialName:value.credential_name, credentialID:value.credential_id,
    credentialRevision:value.credential_revision || "",
    forgeEndpoint:value.forge_endpoint,
    expiresAt, startedAt, receivedAt, remainingMs:Math.min(expiresAt-startedAt.wall,120000),
  };
  return bridgePreviewRemaining(reviewed,receivedAt,startedAt)>0 ? reviewed : null;
}

function readRepoOriginReceipt(value, target, expected) {
  if (value?.target!==target.target_id || value.status!=="confirmed_original_acknowledgment" ||
      !linkUUID(value.origin_request_id) || !linkUUID(value.repository_id) ||
      !positiveInt(value.github_id) || !positiveInt(value.github_owner_id) ||
      !safeGitHubSegment(value.owner) || !safeGitHubSegment(value.name) ||
      !stockStageLabel(value.forge_endpoint)) return null;
  if (expected && (value.origin_request_id!==expected.originRequestID || value.github_id!==expected.githubID ||
      value.github_owner_id!==expected.githubOwnerID)) return null;
  return {
    stage:"recorded", originRequestID:value.origin_request_id, repositoryID:value.repository_id,
    githubID:value.github_id, githubOwnerID:value.github_owner_id,
    owner:value.owner, name:value.name, forgeEndpoint:value.forge_endpoint,
    expected:{originRequestID:value.origin_request_id, githubID:value.github_id, githubOwnerID:value.github_owner_id},
  };
}

export function ReviewedRepositoryOrigin({target, blocked, attempt, onAttempt, initialReview=null, initialUnsupported=false}) {
  const token=useRef(null), active=useRef(null), epoch=useRef(0);
  const [review,setReview]=useState(initialReview), [approved,setApproved]=useState(false);
  const [unsupported,setUnsupported]=useState(initialUnsupported);
  const [busy,setBusy]=useState(false), [message,setMessage]=useState("");
  useEffect(()=>{
    const restored=e=>{if(e.persisted){epoch.current++;setReview(null);setApproved(false);if(token.current)token.current.value="";}};
    window.addEventListener("pageshow",restored);
    return ()=>{active.current?.abort();active.current=null;window.removeEventListener("pageshow",restored);};
  },[target.target_id]);
  const valid=review?.bound===target && !attempt && !blocked &&
    bridgePreviewRemaining(review,readBridgePreviewClock(),review.receivedAt)>0 ? review : null;
  async function send(action) {
    if(active.current || !hasRepoOrigin(target) || (action!=="status" && (blocked||attempt)) ||
        (action==="confirm" && (!valid||!approved||bridgePreviewRemaining(valid,readBridgePreviewClock(),valid.receivedAt)<=0))) return;
    const credential=token.current.value.trim();token.current.value="";
    if(!validReviewDigest(credential)){setMessage("Enter the separate management token for this repository registration request.");return;}
    const startedAt=readBridgePreviewClock(), currentEpoch=epoch.current;
    if(action==="review"&&!startedAt){setMessage("The review clock is unavailable. No request was sent.");return;}
    const controller=new AbortController();
    active.current=controller;setBusy(true);setMessage("");setReview(null);setApproved(false);
    const expected=action==="confirm"?{originRequestID:valid.originRequestID,githubID:valid.githubID,githubOwnerID:valid.githubOwnerID}:attempt?.expected;
    if(action==="confirm")onAttempt(target.target_id,{stage:"unknown",expected});
    const timer=setTimeout(()=>controller.abort(),14000);
    try {
      const body=action==="confirm"?{target:target.target_id,review_token:valid.token,confirm:true}:{target:target.target_id};
      const response=await fetch("/admin/api/v1/incus-setup/repository-origin/"+action,{
        method:"POST",signal:controller.signal,redirect:"error",cache:"no-store",credentials:"omit",
        headers:{Authorization:"Bearer "+credential,"Content-Type":"application/json",Accept:"application/json"},body:JSON.stringify(body)});
      const data=await response.json();
      if(active.current!==controller)return;
      if(response.status===501 && data?.status==="unsupported_stock_garm_origin_capability"){
        setUnsupported(true);
        if(action==="confirm")onAttempt(target.target_id,null);
        return;
      }
      if(action==="confirm" && response.status===409 && data?.status==="origin_conflict"){
        setMessage("Duplicate or conflicting repository registration already exists upstream. No second write was sent; check original receipt status or resolve manually in GARM.");
        return;
      }
      if(action==="review"){
        if(response.status===409 && data?.status==="read_status_only"){
          onAttempt(target.target_id,{stage:"unknown"});return;
        }
        const next=response.status===200 && epoch.current===currentEpoch && readRepoOriginReview(data,target,startedAt);
        if(!next)throw Error("No verified repository origination review.");
        setUnsupported(false);setReview(next);return;
      }
      const receipt=response.status===200 && readRepoOriginReceipt(data,target,expected);
      if(!receipt)throw Error("No verified repository origination receipt.");
      setUnsupported(false);onAttempt(target.target_id,receipt);
    }catch{
      if(active.current===controller)setMessage(action==="review"
        ?"No compatible repository origination review was available. No registration was requested."
        :action==="status"?"No matching original repository receipt was verified. This does not establish that nothing changed."
        :"The repository registration outcome is uncertain. Check original receipt status without sending a second write.");
    }finally{clearTimeout(timer);if(active.current===controller){active.current=null;setBusy(false);}}
  }
  return <section aria-label="New repository original acknowledgment">
    <h5>New repository original acknowledgment</h5>
    <p>Automatic new-repository registration requires an upstream GARM server supporting atomic request-keyed receipts and immutable numeric GitHub owner/repository identity binding. Slugs and pasted UUIDs are never accepted as proof.</p>
    {unsupported&&<p role="status">Automatic new-repository registration is unavailable on stock GARM v0.2.2 (missing atomic request-keyed origination and immutable numeric GitHub identity receipt). Register and manage new repositories manually in Stock GARM; manual creation and pasted UUIDs do not create an automatic controller receipt.</p>}
    <label>Repository origination management token <input type="password" autoComplete="off" spellCheck={false} ref={token} disabled={busy}/></label>
    {!attempt&&<button type="button" disabled={busy||blocked} onClick={()=>send("review")}>Review new repository registration</button>}
    {valid&&<>
      <dl>
        <dt>GitHub repository</dt><dd><code>{valid.owner}/{valid.name}</code></dd>
        <dt>Immutable numeric GitHub repository ID</dt><dd><code>{valid.githubID}</code></dd>
        <dt>Immutable numeric GitHub owner ID</dt><dd><code>{valid.githubOwnerID}</code></dd>
        <dt>Credential scope</dt><dd><code>{valid.credentialName}</code> (ID <code>{valid.credentialID}</code>{valid.credentialRevision&&<>, revision <code>{valid.credentialRevision}</code></>})</dd>
        <dt>Forge endpoint</dt><dd><code>{valid.forgeEndpoint}</code></dd>
        <dt>Origin request ID</dt><dd><code>{valid.originRequestID}</code></dd>
      </dl>
      <p>Review expires at <time dateTime={new Date(valid.expiresAt).toISOString()}>{new Date(valid.expiresAt).toLocaleTimeString()}</time>. Repository will be registered dormant/disabled by default.</p>
      <label><input type="checkbox" checked={approved} disabled={busy} onChange={e=>setApproved(e.target.checked)}/> I approve registering only this pinned numeric GitHub repository identity in dormant mode.</label>
      <button type="button" disabled={busy||!approved} onClick={()=>send("confirm")}>Register reviewed repository</button>
    </>}
    <button type="button" disabled={busy} onClick={()=>send("status")}>Check original repository receipt without registering</button>
    {attempt?.stage==="recorded"?<>
      <dl>
        <dt>Original GARM repository ID</dt><dd><code>{attempt.repositoryID}</code></dd>
        <dt>Origin request ID</dt><dd><code>{attempt.originRequestID}</code></dd>
        <dt>Immutable numeric GitHub IDs</dt><dd>repo <code>{attempt.githubID}</code>, owner <code>{attempt.githubOwnerID}</code> (<code>{attempt.owner}/{attempt.name}</code>)</dd>
      </dl>
      <p role="status">Original repository acknowledgment verified. Next step: review and stage a disabled Stock pool for this acknowledged repository. Placement is not enabled.</p>
    </>:attempt&&<p role="status">{busy?"Checking original repository receipt…":"Repository registration held for read-only receipt recovery. No retry was sent."}</p>}
    {message&&<p role="status">{message}</p>}
  </section>;
}

const stockRequestTarget = target => target.commissionedRepository ? {target:target.target_id, repository_id:target.commissionedRepository} : {target:target.target_id};

const hasStockHandoff = target => typeof target?.target_id==="string" && target.repository_handoff_target===target.target_id;

function readStockHandoff(value, target, status) {
  const numericGitHubID=id=>typeof id==="string" && /^[1-9][0-9]{0,18}$/.test(id);
  if (value?.target!==target.target_id || value.status!==status || (target.commissionedRepository && value.repository_id!==target.commissionedRepository) || !linkUUID(value.link_id) || !linkUUID(value.repository_id) ||
      !numericGitHubID(value.github_id) || !numericGitHubID(value.github_owner_id) || !safeGitHubSegment(value.owner) ||
      !safeGitHubSegment(value.name) || !positiveInt(value.credential_id) || !stockStageLabel(value.credential_name) ||
      !stockStageLabel(value.forge_endpoint) || !Number.isFinite(linkUTC(value.credential_updated_at)) ||
      !Number.isFinite(linkUTC(value.observed_at))) return null;
  return value;
}

function StockRepositoryHandoff({target, blocked}) {
  const {plan, setPlan} = useRepositorySelection();
  const token=useRef(null), active=useRef(null), epoch=useRef(0);
  const [review,setReview]=useState(null), [linked,setLinked]=useState(null), [approved,setApproved]=useState(false);
  const [busy,setBusy]=useState(false), [message,setMessage]=useState("");
  useEffect(()=>{
    const restored=e=>{if(e.persisted){epoch.current++;setReview(null);setLinked(null);setApproved(false);if(token.current)token.current.value="";}};
    window.addEventListener("pageshow",restored);
    return ()=>{active.current?.abort();active.current=null;window.removeEventListener("pageshow",restored);};
  },[]);
  const valid=review?.target===target && !blocked && bridgePreviewRemaining(review,readBridgePreviewClock(),review.receivedAt)>0 ? review : null;
  async function send(action) {
    if(active.current || (action!=="status" && blocked) || (action==="confirm" && (!valid || !approved)))return;
    const credential=token.current.value.trim(); token.current.value="";
    if(!validReviewDigest(credential)){setMessage("Enter the management token for the repository handoff.");return;}
    const startedAt=readBridgePreviewClock(), currentEpoch=epoch.current;
    if(action==="review"&&!startedAt){setMessage("The review clock is unavailable.");return;}
    const controller=new AbortController(); active.current=controller;
    const timer=setTimeout(()=>controller.abort(),12000);
    // Drop the prior association before a new handoff, even if it fails.
    const selection = plan.map(row => {
      const same = target.commissionedRepository ? row.registration === target.commissionedRepository :
        row.handoffTarget === target.target_id;
      return same ? {...row, registration:undefined, handoffTarget:undefined} : row;
    });
    setPlan(selection);
    setBusy(true);setReview(null);setLinked(null);setApproved(false);setMessage("");
    try {
      const body=stockRequestTarget(target);
      if(action==="confirm")Object.assign(body,{review_token:valid.data.review_token,confirm:true});
      const response=await fetch("/admin/api/v1/incus-setup/repository-handoff/"+action,{
        method:"POST",signal:controller.signal,redirect:"error",cache:"no-store",credentials:"omit",
        headers:{Authorization:"Bearer "+credential,"Content-Type":"application/json",Accept:"application/json"},body:JSON.stringify(body)});
      const data=await response.json();
      if(active.current!==controller || currentEpoch!==epoch.current)return;
      const view=response.status===200 && readStockHandoff(data,target,action==="review"?"verified_native_registration":"linked_verified_native_registration");
      if(!view)throw Error();
      if(action==="review"){
        const expiresAt=linkUTC(view.expires_at), receivedAt=readBridgePreviewClock();
        const next={target,data:view,expiresAt,receivedAt,startedAt,remainingMs:Math.min(expiresAt-startedAt.wall,120000)};
        if(!validReviewDigest(view.review_token) || !Number.isFinite(expiresAt) || !(bridgePreviewRemaining(next,receivedAt,startedAt)>0))throw Error();
        setReview(next);
      }else{
        if(action==="confirm" && ["link_id","repository_id","github_id","github_owner_id","owner","name","credential_id","credential_name","credential_updated_at","forge_endpoint"]
          .some(key=>view[key]!==valid.data[key]))throw Error();
        // Bind only the exact checklist row present when this read began.
        const match = selection.find(row => matchesHandoff(row, view));
        setPlan(rows => rows.map(row => {
          if (row === match) return {...row, registration:view.repository_id, scoped:Boolean(target.commissionedRepository), registrationObservedAt:view.observed_at, handoffTarget:target.target_id};
          if (row.registration === view.repository_id && !matchesHandoff(row, view)) {
            const {registration, handoffTarget, ...identity} = row;
            return identity;
          }
          return row;
        }));
        setLinked(view);
      }
    }catch{
      if(active.current===controller && currentEpoch===epoch.current)setMessage(action==="confirm"?
        "The controller link could not be confirmed. Check its status before requesting another review.":
        "No link was verified. Check the exact native registration, GitHub identity, and credential scope in their respective consoles.");
    }finally{clearTimeout(timer);if(active.current===controller){active.current=null;setBusy(false);}}
  }
  const shown=valid?.data || linked;
  return <section aria-label="Stock GARM repository handoff">
    <h5>Stock GARM repository handoff</h5>
    <p>Register the repository in native GARM using the approved GitHub App credential. Record the exact registration with the controller administrator. If GARM returns an ambiguous result, resolve it in native GARM before commissioning the returned registration.</p>
    <label>Repository handoff management token <input type="password" autoComplete="off" ref={token} disabled={busy}/></label>
    <button type="button" disabled={blocked||busy} onClick={()=>send("review")}>Review native registration</button>
    <button type="button" disabled={busy} onClick={()=>send("status")}>Check verified repository link</button>
    {shown&&<dl>
      <dt>GitHub repository</dt><dd><code>{shown.owner}/{shown.name}</code></dd>
      <dt>GitHub numeric repository and owner IDs</dt><dd><code>{shown.github_id}</code> and <code>{shown.github_owner_id}</code></dd>
      <dt>Native GARM registration</dt><dd><code>{shown.repository_id}</code></dd>
      <dt>Native GitHub App credential scope</dt><dd><code>{shown.credential_name}</code> · <code>{shown.credential_id}</code> · <code>{shown.forge_endpoint}</code> · updated <code>{shown.credential_updated_at}</code></dd>
    </dl>}
    {valid&&<>
      <label><input type="checkbox" checked={approved} disabled={busy} onChange={e=>setApproved(e.target.checked)}/> I confirm this exact registration and GitHub identity.</label>
      <button type="button" disabled={busy||!approved} onClick={()=>send("confirm")}>Link or refresh verified repository</button>
    </>}
    {linked && plan.length > 0 && <p>{plan.some(row => matchesHandoff(row, linked) && row.registration === linked.repository_id)
      ? "Matched the selected GitHub identity." : "No current checklist match. Review the selected identity and check the link again."} <a href="#github-repository-catalog">Return to onboarding checklist</a></p>}
    {linked&&<p role="status">The controller link is recorded and the native registration was verified. Continue with disabled pool staging.</p>}
    {message&&<p role="status">{message}</p>}
  </section>;
}

const hasStockStage = target => typeof target?.target_id==="string" && /^[A-Za-z0-9_-]{1,64}$/.test(target.target_id) &&
  target.stock_stage_target===target.target_id;
const stockStageLabel = value => typeof value==="string" && value.length<=128 && value.trim()===value && /^[ -~]+$/.test(value);

function readStockStageReview(value,target,startedAt) {
  if (!startedAt || value?.target!==target.target_id || value.status!=="reviewed_disabled_only" || (target.commissionedRepository && target.commissionedRepository!==value.repository) ||
      !linkUUID(value.repository) || !linkUUID(value.stage_id) ||
      !stockStageLabel(value.provider) || !stockStageLabel(value.forge) ||
      ![value.review_token,value.repository_fingerprint,value.spec_fingerprint].every(validReviewDigest)) return null;
  const expiresAt=linkUTC(value.expires_at), receivedAt=readBridgePreviewClock();
  if (!Number.isFinite(expiresAt)) return null;
  const githubIdentity = positiveInt(value.github_id) && positiveInt(value.github_owner_id) &&
    safeGitHubSegment(value.owner) && safeGitHubSegment(value.name)
    ? {githubID:value.github_id, githubOwnerID:value.github_owner_id, owner:value.owner, name:value.name,
      credentialName:stockStageLabel(value.credential_name)?value.credential_name:"",
      credentialID:positiveInt(value.credential_id)?value.credential_id:0}
    : null;
  const reviewed={bound:target,token:value.review_token,repository:value.repository,provider:value.provider,forge:value.forge,
    stageID:value.stage_id,repositoryFingerprint:value.repository_fingerprint,specFingerprint:value.spec_fingerprint,
    githubIdentity, expiresAt,startedAt,receivedAt,remainingMs:Math.min(expiresAt-startedAt.wall,120000)};
  return bridgePreviewRemaining(reviewed,receivedAt,startedAt)>0 ? reviewed : null;
}

function readStockStageReceipt(value,target,expected) {
  if (value?.target!==target.target_id || value.status!=="historical_disabled_stage" || (target.commissionedRepository && target.commissionedRepository!==value.repository) ||
      ![value.repository,value.stage_id,value.pool].every(linkUUID) || !stockStageLabel(value.provider) ||
      (expected && (value.repository!==expected.repository || value.provider!==expected.provider ||
        value.stage_id!==expected.stageID))) return null;
  return {stage:"recorded",repository:value.repository,provider:value.provider,pool:value.pool,stageID:value.stage_id,
    expected:{repository:value.repository,provider:value.provider,stageID:value.stage_id}};
}

const hasGroupStage = target => typeof target?.target_id==="string" && /^[A-Za-z0-9_-]{1,64}$/.test(target.target_id) &&
  target.group_stage_target===target.target_id;
const groupFields=["host_id","repository","provider","pool","group","group_policy_revision"];

function groupStageScope(value,target,status) {
  if(value?.target!==target.target_id || value.status!==status || value.activation_allowed!==false ||
      typeof value.host_id!=="string" || !/^[A-Za-z0-9_-]{1,64}$/.test(value.host_id) || !stockStageLabel(value.provider) ||
      ![value.repository,value.pool,value.group].every(linkUUID) ||
      !Number.isSafeInteger(value.group_policy_revision) || value.group_policy_revision<0) return null;
  return Object.fromEntries(groupFields.map(key=>[key,value[key]]));
}

function readGroupStageReview(value,target,startedAt) {
  const scope=groupStageScope(value,target,"reviewed_inactive_group_only");
  if (!scope || !startedAt || !validReviewDigest(value.review_token)) return null;
  const expiresAt=linkUTC(value.expires_at), receivedAt=readBridgePreviewClock();
  if(!Number.isFinite(expiresAt)) return null;
  const reviewed={bound:target,token:value.review_token,expected:scope,expiresAt,startedAt,receivedAt,
    remainingMs:Math.min(expiresAt-startedAt.wall,120000)};
  return bridgePreviewRemaining(reviewed,receivedAt,startedAt)>0 ? reviewed : null;
}

function readGroupStageReceipt(value,target,expected) {
  const scope=groupStageScope(value,target,"historical_inactive_group_stage");
  if(!scope || (expected && groupFields.some(key=>scope[key]!==expected[key]))) return null;
  return {stage:"recorded",expected:scope};
}

function GroupStageScope({scope}) {
  const labels=["Enrolled host ID","Repository ID","Stock provider","Disabled pool ID","Group ID","Reviewed group policy revision"];
  return <dl>{groupFields.map((field,i)=><React.Fragment key={field}><dt>{labels[i]}</dt><dd><code>{scope[field]}</code></dd></React.Fragment>)}</dl>;
}

function ReviewedDisabledStage({target,blocked,attempt,onAttempt,group=false}) {
  const gated=group?hasGroupStage:hasStockStage;
  const path=group?"group-stage":"stock-stage";
  const name=group?"Inactive group intent":"Stage a disabled Stock pool";
  const confirmLabel=group?"Record reviewed inactive group intent":"Create reviewed disabled Stock pool";
  const token=useRef(null), active=useRef(null), epoch=useRef(0);
  const [review,setReview]=useState(null), [approved,setApproved]=useState(false);
  const [busy,setBusy]=useState(false), [message,setMessage]=useState("");
  useEffect(()=>{
    const restored=e=>{if(e.persisted){epoch.current++;setReview(null);setApproved(false);if(token.current)token.current.value="";}};
    window.addEventListener("pageshow",restored);
    return ()=>{active.current?.abort();active.current=null;window.removeEventListener("pageshow",restored);};
  },[target.target_id]);
  const valid=review?.bound===target && !attempt && !blocked &&
    bridgePreviewRemaining(review,readBridgePreviewClock(),review.receivedAt)>0 ? review : null;
  useEffect(()=>{
    if(!review)return;
    let previous=review.receivedAt,timer;
    const check=()=>{
      clearTimeout(timer);
      const now=readBridgePreviewClock(), remaining=bridgePreviewRemaining(review,now,previous);
      if(remaining<=0){setReview(null);setApproved(false);setMessage(group?"Inactive group intent review expired.":"Stock pool stage review expired.");return;}
      previous=now;timer=setTimeout(check,Math.min(remaining,1000));
    };
    window.addEventListener("focus",check);document.addEventListener("visibilitychange",check);check();
    return ()=>{clearTimeout(timer);window.removeEventListener("focus",check);document.removeEventListener("visibilitychange",check);};
  },[review]);
  async function send(action) {
    if(active.current || !gated(target) || (action!=="status" && (blocked||attempt)) ||
        (action==="confirm" && (!valid||!approved||bridgePreviewRemaining(valid,readBridgePreviewClock(),valid.receivedAt)<=0))) return;
    const credential=token.current.value.trim();token.current.value="";
    if(!validReviewDigest(credential)){setMessage(group?"Enter the separate management token for this group intent request.":"Enter the separate management token for this Stock pool request.");return;}
    const startedAt=readBridgePreviewClock(), currentEpoch=epoch.current;
    const controller=new AbortController();
    if(action==="review"&&!startedAt){setMessage("The review clock is unavailable. No request was sent.");return;}
    active.current=controller;setBusy(true);setMessage("");setReview(null);setApproved(false);
    const expected=action==="confirm"?(group?valid.expected:{repository:valid.repository,provider:valid.provider,stageID:valid.stageID}):attempt?.expected;
    if(action==="confirm")onAttempt(target.target_id,{stage:"unknown",expected});
    const timer=setTimeout(()=>controller.abort(),14000);
    try {
      const body=stockRequestTarget(target);
      if(action==="confirm")Object.assign(body,{review_token:valid.token,confirm:true});
      const response=await fetch("/admin/api/v1/incus-setup/"+path+"/"+action,{
        method:"POST",signal:controller.signal,redirect:"error",cache:"no-store",credentials:"omit",
        headers:{Authorization:"Bearer "+credential,"Content-Type":"application/json",Accept:"application/json"},body:JSON.stringify(body)});
      const data=await response.json();
      if(active.current!==controller)return;
      if(action==="review"){
        if(response.status===409&&data?.status==="read_status_only"){
          onAttempt(target.target_id,{stage:"unknown"});return;
        }
        const next=response.status===200 && epoch.current===currentEpoch &&
          (group?readGroupStageReview:readStockStageReview)(data,target,startedAt);
        if(!next)throw Error("No verified stock stage review.");
        setReview(next);return;
      }
      if (action==="status" && !group && response.status===409 && data?.status==="unconfirmed_disabled_pool_observed" &&
          data.target===target.target_id && (!target.commissionedRepository || data.repository===target.commissionedRepository) &&
          [data.repository,data.stage_id,data.pool].every(linkUUID) && stockStageLabel(data.provider) && Number.isFinite(linkUTC(data.observed_at)) &&
          (!expected || (data.repository===expected.repository && data.provider===expected.provider && data.stage_id===expected.stageID))) {
        onAttempt(target.target_id,{stage:"unknown",expected:{repository:data.repository,provider:data.provider,stageID:data.stage_id},
          pool:data.pool, observedAt:data.observed_at});
        return;
      }
      const receipt=response.status===200 && (group?readGroupStageReceipt:readStockStageReceipt)(data,target,expected);
      if(!receipt)throw Error("No verified stock stage receipt.");
      onAttempt(target.target_id,receipt);
    }catch{
      if(active.current===controller)setMessage(group?(action==="review"?"No exact inactive group intent review was available. No confirmation was sent."
        : action==="status"?"No matching historical group intent was verified. This does not establish that nothing changed."
        :"The group intent outcome is uncertain. Check historical status without recording again.") : action==="review"?"No exact disabled pool review was available. No confirmation was sent."
        : action==="status"?"No matching historical disabled-stage receipt was verified. This does not establish that nothing changed."
        :"The pool creation outcome is uncertain. Check the historical stage status without creating again.");
    }finally{clearTimeout(timer);if(active.current===controller){active.current=null;setBusy(false);}}
  }
  return <section aria-label={name}>
    <h5>{name}</h5>
    {group?<p>Review the exact disabled pool and existing group. This records inactive intent only. It does not change active group policy, enable the pool, start runners or grant placement.</p>
    :<><p>{hasStockHandoff(target)?"First verify and link the exact native registration using the repository handoff above.":"Guided staging requires an original repository receipt already verified in the controller’s journal. A repository created manually in Stock GARM cannot use this step, even with its returned UUID. Manage it separately in Stock GARM."}</p><p>Review the pinned repository, provider and pool template before creating a disabled pool. This never enables the pool, starts runners, adds a group membership or grants placement.</p></>}
    <label>{group?"Group intent management token":"Stock pool management token"} <input type="password" autoComplete="off" spellCheck={false} ref={token} disabled={busy}/></label>
    {!attempt&&<button type="button" disabled={busy||blocked} onClick={()=>send("review")}>{group?"Review inactive group intent":"Review disabled Stock pool"}</button>}
    {valid&&<>
      {group?<GroupStageScope scope={valid.expected}/>:<dl><dt>Repository ID</dt><dd><code>{valid.repository}</code></dd>
        {valid.githubIdentity&&<><dt>Verified numeric GitHub identity</dt><dd><code>{valid.githubIdentity.owner}/{valid.githubIdentity.name}</code> (repo ID <code>{valid.githubIdentity.githubID}</code>, owner ID <code>{valid.githubIdentity.githubOwnerID}</code>)</dd>
        {valid.githubIdentity.credentialName&&<><dt>Verified credential scope</dt><dd><code>{valid.githubIdentity.credentialName}</code>{valid.githubIdentity.credentialID>0&&<> (ID <code>{valid.githubIdentity.credentialID}</code>)</>}</dd></>}</>}
        <dt>Stock provider</dt><dd><code>{valid.provider}</code></dd>
        <dt>Forge</dt><dd><code>{valid.forge}</code></dd>
        <dt>Stage ID</dt><dd><code>{valid.stageID}</code></dd>
        <dt>Repository fingerprint</dt><dd><code>{valid.repositoryFingerprint}</code></dd>
        <dt>Pool template/spec fingerprint</dt><dd><code>{valid.specFingerprint}</code></dd></dl>}
      <p>Review expires at <time dateTime={new Date(valid.expiresAt).toISOString()}>{new Date(valid.expiresAt).toLocaleTimeString()}</time>. {group?"No group intent has been requested.":"No creation has been requested."}</p>
      <label><input type="checkbox" checked={approved} disabled={busy} onChange={e=>setApproved(e.target.checked)}/> {group?"I approve recording only this inactive group intent.":"I approve creating only this disabled Stock pool."}</label>
      <button type="button" disabled={busy||!approved} onClick={()=>send("confirm")}>{confirmLabel}</button>
    </>}
    <button type="button" disabled={busy} onClick={()=>send("status")}>{group?"Check historical group intent without recording":"Check historical Stock pool stage without creating"}</button>
    {!group && attempt?.stage==="unknown" && attempt.observedAt && <p>Native GARM reported disabled pool <code>{attempt.pool}</code> in repository <code>{attempt.expected.repository}</code> at <time dateTime={attempt.observedAt}>{new Date(attempt.observedAt).toLocaleString()}</time>. Original stage <code>{attempt.expected.stageID}</code> remains unconfirmed. Keep the pool disabled and have the GARM administrator reconcile this stage against the original journal.</p>}
    {attempt?.stage==="recorded"?(group?<><GroupStageScope scope={attempt.expected}/>
      <p role="status">Historical inactive group intent recorded. This is not active membership, qualification or authorization for placement.</p></>:<>
      <dl><dt>Repository ID</dt><dd><code>{attempt.repository}</code></dd><dt>Stock provider</dt><dd><code>{attempt.provider}</code></dd>
        <dt>Pool ID</dt><dd><code>{attempt.pool}</code></dd><dt>Stage ID</dt><dd><code>{attempt.stageID}</code></dd></dl>
      <p role="status">Historical disabled Stock pool stage recorded. This is not current qualification, activation or group membership.</p>
    </>):attempt&&<p role="status">{group?(busy?"Checking the group intent outcome…":"Group intent held for read-only recovery. No retry was sent.")
      :(busy?"Checking the Stock stage outcome…":"Stock stage held for read-only recovery. No retry was sent.")}</p>}
    {message&&<p role="status">{message}</p>}
  </section>;
}

export function IncusHostSetup({onDiscoveryHint,sshObservation}) {
  const [targets, setTargets]=useState([]), [id,setID]=useState(""), [review,setReview]=useState(null), [message,setMessage]=useState(""), [busy,setBusy]=useState(false), [approved,setApproved]=useState(false);
  const previousInspection=useRef(new Map());
  const [linkAttempts,setLinkAttempts]=useState({});
  const [originAttempts,setOriginAttempts]=useState({});
  const [stockAttempts,setStockAttempts]=useState({});
  const [groupAttempts,setGroupAttempts]=useState({});
  const [bridgePlan,setBridgePlan]=useState(null), [bridgeRefusal,setBridgeRefusal]=useState(null), [bridgeApproved,setBridgeApproved]=useState(false), [bridgeAttempts,setBridgeAttempts]=useState({});
  const token=useRef(null), active=useRef(null), previewEpoch=useRef(0);
  useEffect(()=>{
    const restored=event=>{
      if(!event.persisted)return;
      // Also fence a preview whose request began before a BFCache restore.
      previewEpoch.current++;
      setBridgePlan(null);setBridgeApproved(false);setApproved(false);
      setReview(current=>current&&(current.bridgePreview||current.setupReviewWindow)?
        {...current,bridgePreview:null,setupReviewWindow:null}:current);
    };
    window.addEventListener("pageshow",restored);
    return ()=>{
      active.current?.abort();active.current=null;
      window.removeEventListener("pageshow",restored);
    };
  },[]);
  const target=targets.find(t=>t.target_id===id);
  const matchingTarget=matchingSetup(targets,sshObservation?.target);
  const [scopeSelection,setScopeSelection]=useState(null);
  const scopeIDs=target?.repository_handoff_ids;
  const selectedRepository=scopeSelection?.target===id && Array.isArray(scopeIDs) && scopeIDs.includes(scopeSelection.repository) ? scopeSelection.repository : "";
  const stockTarget=useMemo(()=>{
    if(scopeIDs===undefined)return target;
    if(!selectedRepository || !linkUUID(selectedRepository))return null;
    return {...target,commissionedRepository:selectedRepository};
  },[target,scopeIDs,selectedRepository]);
  const stockKey=selectedRepository ? id+"/"+selectedRepository : id;
  const cleanBaseline=target?.clean_baseline_profile===true;
  const setupReviewWindow=review?.setupReviewWindow;
  const held=target?.unresolved_installation_hold===true ||
    ["pending","held"].includes((review?.workflow??target?.workflow)?.prerequisites?.state);
  const preview=review?.bridgePreview;
  const bridgeStatus=Object.hasOwn(bridgeAttempts,id)?bridgeAttempts[id]:null;
  const bridgeUnresolved=Boolean(bridgeStatus&&bridgeStatus!=="verified");
  const bridgeBlocked=held||target?.running===true;
  function setupReviewCurrent() {
    return setupReviewWindow?.target===target && canApplyState(review?.report.state) &&
      bridgePreviewRemaining(setupReviewWindow,readBridgePreviewClock(),setupReviewWindow.receivedAt)>0;
  }
  const reviewAvailable=setupReviewCurrent() && (!cleanBaseline || review?.report.state==="pristine") && !held && !bridgeUnresolved && !target?.running && review?.target_id===id &&
    review?.host_preflight?.stock_dir_apply_withheld!==true && canApplyState(review.report?.state) && validReviewDigest(review.review_digest) &&
    (review.report.state!=="missing" || validDebianVersion(review.report.server_version));
  useEffect(()=>{
    if(!setupReviewWindow)return;
    let previous=setupReviewWindow.receivedAt,timer;
    const check=()=>{
      clearTimeout(timer);
      const now=readBridgePreviewClock(), remaining=bridgePreviewRemaining(setupReviewWindow,now,previous);
      if(remaining<=0){
        setApproved(false);
        setReview(current=>current?.setupReviewWindow===setupReviewWindow?{...current,setupReviewWindow:null}:current);
        return;
      }
      previous=now;timer=setTimeout(check,Math.min(1000,remaining));
    };
    window.addEventListener("focus",check);document.addEventListener("visibilitychange",check);check();
    return ()=>{clearTimeout(timer);window.removeEventListener("focus",check);document.removeEventListener("visibilitychange",check);};
  },[setupReviewWindow]);
  useEffect(()=>{
    if(!preview)return;
    let previous=preview.receivedAt;
    let timer, expired=false;
    function check() {
      clearTimeout(timer);
      if(expired)return;
      const now=readBridgePreviewClock(), remaining=bridgePreviewRemaining(preview,now,previous);
      if(remaining<=0){
        expired=true;
        setReview(current=>current?.bridgePreview===preview?{...current,bridgePreview:null}:current);
        return;
      }
      previous=now;
      // A visible tab may resume without a focus or visibility event.
      timer=setTimeout(check,Math.min(remaining,1000));
    }
    window.addEventListener("focus",check);
    document.addEventListener("visibilitychange",check);
    check();
    return ()=>{
      clearTimeout(timer);
      window.removeEventListener("focus",check);
      document.removeEventListener("visibilitychange",check);
    };
  },[preview]);
  useEffect(()=>{
    if (!bridgePlan) return;
    let previous=bridgePlan.receivedAt, timer;
    const check=()=>{
      clearTimeout(timer);
      const now=readBridgePreviewClock(), remaining=bridgePreviewRemaining(bridgePlan,now,previous);
      if (remaining<=0) {setBridgePlan(null);setBridgeApproved(false);return;}
      previous=now;timer=setTimeout(check,Math.min(remaining,1000));
    };
    window.addEventListener("focus",check);document.addEventListener("visibilitychange",check);
    check();
    return ()=>{clearTimeout(timer);window.removeEventListener("focus",check);document.removeEventListener("visibilitychange",check);};
  },[bridgePlan]);
  const showPreview=!held&&preview&&bridgePreviewRemaining(preview,readBridgePreviewClock(),preview.receivedAt)>0;
  const profile=review?.connector_profile;
  const matchedProfile=!held&&!bridgeUnresolved&&!["pending","held"].includes(review?.workflow?.enrollment?.state)&&review?.report.state==="configured"&&review.connector_route==="authenticated_same_daemon"&&
    typeof profile==="string"&&/^[A-Za-z0-9_-]{1,64}$/.test(profile)&&profile===target?.connector_profile?profile:"";
  function latchHold(targetID){
    setTargets(previous=>previous.map(t=>t.target_id===targetID?{...t,unresolved_installation_hold:true}:t));
  }
  const [following,setFollowing]=useState(false);
  // Follow only the local journal. Never reissue the installation or start a
  // remote inspection using a credential supplied for status readback.
  async function followReceipt(){
    const digest=target?.last_attempt?.review_digest;
    if(active.current||!validReviewDigest(digest))return;
    const secret=token.current.value.trim();token.current.value="";
    if(!/^[a-f0-9]{64}$/.test(secret)){setMessage("Enter the separate Incus setup token for this action.");return;}
    const controller=new AbortController();
    active.current=controller;setBusy(true);setFollowing(true);
    setReview(null);setApproved(false);setBridgePlan(null);setBridgeApproved(false);onDiscoveryHint?.(null);
    const timer=setTimeout(()=>controller.abort(),120000);
    try{
      for(let count=0;count<24;count++){
        setMessage("Following installation receipt · "+(count+1)+" of 24 checks. No installation will be sent.");
        const response=await fetch("/admin/api/v1/incus-setup",{signal:controller.signal,redirect:"error",cache:"no-store",credentials:"omit",headers:{Authorization:"Bearer "+secret,Accept:"application/json"}});
        if(response.status!==200)throw Error();
        const data=await response.json();
        const matches=data.targets.filter(t=>t.target_id===id);
        const row=matches[0];
        if(controller.signal.aborted||active.current!==controller)return;
        if(matches.length!==1||row.last_attempt?.target_id!==id||row.last_attempt.review_digest!==digest||
          ["address","port","admin_user","host_key","admin_key_fingerprint","recipe_sha256","connector_profile","target_revision"].some(k=>row[k]!==target[k])||
          JSON.stringify(row.bootstrap)!==JSON.stringify(target.bootstrap))throw Error();
        if(row.running===false){
          if(row.last_attempt.status!=="verified"||row.unresolved_installation_hold!==false||
             ["held","pending"].includes(row.workflow?.prerequisites?.state))throw Error();
          setTargets(prev=>prev.map(t=>t.target_id===id?row:t));
          setMessage("Matching installation receipt verified. Inspect this server to confirm its current connector and continue to enrollment.");
          return;
        }
        if(row.running!==true)throw Error();
        setTargets(prev=>prev.map(t=>t.target_id===id?{...t,running:true,progress:row.progress}:t));
        await new Promise(resolve=>{
          const done=()=>{clearTimeout(delay);controller.signal.removeEventListener("abort",done);resolve();};
          const delay=setTimeout(done,5000);
          controller.signal.addEventListener("abort",done,{once:true});
        });
        if(controller.signal.aborted)throw Error();
      }
      throw Error();
    }catch{
      if(active.current===controller)setMessage("Receipt follow stopped. Reload status and verify the original target and review digest before continuing. No retry was sent.");
    }finally{
      clearTimeout(timer);
      if(active.current===controller){active.current=null;setFollowing(false);setBusy(false);}
    }
  }
  async function send(action){
    if(active.current || (action!=="list"&&!target) || (action==="apply"&&(!reviewAvailable||!approved||!setupReviewCurrent())))return;
    const recover=action==="recover_completed_setup";
    if(recover && (!held || target.completed_setup_recovery_available!==true))return;
    const bridge=["bridge_review","bridge_apply","bridge_receipt"].includes(action);
    const bridgeChange=action==="bridge_apply";
    if (bridge && (target.bridge_apply_configured!==true ||
        (action!=="bridge_receipt" && (bridgeBlocked||bridgeStatus)))) return;
    if (bridgeChange && (!bridgeApproved || bridgePlan?.target!==target ||
        bridgePreviewRemaining(bridgePlan,readBridgePreviewClock(),bridgePlan.receivedAt)<=0)) {
      setBridgePlan(null);setBridgeApproved(false);
      setMessage("Bridge package review expired. Request a fresh review.");
      return;
    }
    const secret=token.current.value.trim();token.current.value="";
    if(!/^[a-f0-9]{64}$/.test(secret)){setMessage("Enter the separate Incus setup token for this action.");return;}
    const controller=new AbortController();active.current=controller;setBusy(true);setApproved(false);setMessage("");onDiscoveryHint?.(null);
    const timer=setTimeout(()=>controller.abort(),14000);
    const change=action==="apply";
    const body=action==="list"?null:{target_id:id,action,
      ...(target.target_revision ? {target_revision:target.target_revision}:{}),
      ...(change||bridgeChange?{review_digest:change?review.review_digest:bridgePlan.digest,confirm_install:true}:{})};
    const recordBridge=status=>setBridgeAttempts(previous=>({...previous,[id]:status}));
    if (bridgeChange) recordBridge("pending");
    setBridgePlan(null);setBridgeRefusal(null);setBridgeApproved(false);
    setReview(null);
    try{
      const epoch=previewEpoch.current, startedAt=readBridgePreviewClock();
      const response=await fetch("/admin/api/v1/incus-setup",{method:body?"POST":"GET",signal:controller.signal,redirect:"error",cache:"no-store",credentials:"omit",headers:{Authorization:"Bearer "+secret,Accept:"application/json",...(body?{"Content-Type":"application/json"}:{})},...(body?{body:JSON.stringify(body)}:{})});
      const data=await response.json();
      if(active.current!==controller)return;
      if(response.status===412){
        setMessage("The setup destination, recipe or connector changed. Reload targets and verify the host key again.");
        setTargets([]);setID("");return;
      }
      if (bridge) {
        const result=data?.bridge_result;
        if (action==="bridge_review") {
          if (response.status===409 && data?.target_id===id && typeof data?.bridge_refusal?.code==="string" &&
              Object.hasOwn(bridgeRefusalMessages,data.bridge_refusal.code)) {
            setBridgeRefusal(data.bridge_refusal.code);return;
          }
          const plan=response.ok && data?.target_id===id && epoch===previewEpoch.current &&
            readBridgePlan(data.bridge_plan,target,startedAt);
          if (!plan) throw Error("No verified bridge package review.");
          setBridgePlan(plan);return;
        }
        if (action==="bridge_receipt" && response.status===404) {
          setMessage(bridgeUnresolved?"No durable package receipt was found. The earlier request may still be unresolved; do not replay it."
            :"No prior package operation receipt was found.");
          return;
        }
        if (data?.target_id!==id) throw Error("Unexpected package target.");
        if (result?.status==="pending" && (response.status===409 ||
            response.status===(bridgeChange?202:200))) {recordBridge("pending");return;}
        if (action==="bridge_receipt" && response.status===200 && result?.status==="verified_finite_closure" &&
            (result.after_status===undefined || validReviewDigest(result.after_status))) {
          recordBridge("verified");return;
        }
        throw Error("No trustworthy bridge package receipt.");
      }
      if(change&&response.status===409&&data?.code===unresolvedHoldCode){
        // The receipt belongs to the submitted request, not a later selection.
        latchHold(body.target_id);
        return;
      }
      if(!response.ok)throw Error(data.error||"Request unavailable.");
      if(action==="list"){
        if(!Array.isArray(data.targets)||data.targets.some(t=>!t?.target_id||
            t.target_revision!==undefined&&!validReviewDigest(t.target_revision))||
            new Set(data.targets.map(t=>t.target_id)).size!==data.targets.length)throw Error("Invalid target response.");
        const candidate=matchingSetup(data.targets,sshObservation?.target);
        if(target&&data.targets.find(t=>t.target_id===id)?.target_revision!==target.target_revision){
          setID("");
          setMessage("The previous target changed. Select it again and verify its identity.");
        }else if(!id&&candidate)setID(candidate.target_id);
        setTargets(previous=>{
          const heldIDs=new Set(previous.filter(t=>t.unresolved_installation_hold===true).map(t=>t.target_id));
          return data.targets.map(t=>heldIDs.has(t.target_id)&&t.unresolved_installation_hold!==false?
            {...t,unresolved_installation_hold:true}:t);
        });
        if(!target||data.targets.find(t=>t.target_id===id)?.target_revision===target.target_revision)setMessage(candidate&&!id?"A unique SSH identity matched. Review the administrator pairing before authorizing inspection.":!data.targets.length?"No pinned setup targets. Ask the commissioning administrator to configure a setup target and separate administrator credential. Saving an inventory target alone cannot authorize setup.": "Select a target to inspect. List does not contact hosts.");
        return;
      }
      if(data.target_id!==body.target_id)throw Error("Unexpected target in response.");
      if(recover){
        const receipt=data.last_attempt;
        if(response.status!==200 || data.unresolved_installation_hold!==false || receipt?.target_id!==id || receipt.status!=="verified" ||
            !validReviewDigest(receipt.review_digest) || receipt.review_digest!==target.last_attempt?.review_digest)throw Error("Completed setup receipt not verified; reload target status.");
        setTargets(previous=>previous.map(t=>t.target_id===id?{...t,last_attempt:receipt,unresolved_installation_hold:false,workflow:null,recent_attempts:undefined,completed_setup_recovery_available:false}:t));
        setMessage("Completed setup and its connector were verified. Inspect the host before continuing to enrollment.");
        return;
      }
      if(change){
        if(response.status!==202||data.review_digest!==body.review_digest||data.status!=="unknown")throw Error("Unexpected installation receipt.");
        latchHold(body.target_id);
        setTargets(previous=>previous.map(t=>t.target_id===body.target_id?{...t,last_attempt:{target_id:body.target_id,review_digest:body.review_digest,status:"unknown"},recent_attempts:undefined}:t));
        setMessage("Installation request recorded; completion is not verified. Reload targets and status to check the outcome.");
        return;
      }
      if(data.report?.outcome!=="observed"||data.report.placement_eligible!==false||!Object.hasOwn(states,data.report.state))throw Error("Unrecognized host observation.");
      // Inspection can discover a hold the list has not seen; only a new
      // explicit target list can clear it.
      if(data.unresolved_installation_hold===true||["held","pending"].includes(data.workflow?.prerequisites?.state))latchHold(body.target_id);
      const bridgePreview=epoch===previewEpoch.current?bridgePreviewFrom(data,startedAt):null;
      delete data.bridge_dependency_preview;
      const receivedAt=readBridgePreviewClock();
      // Debit the request time from the gateway’s five-minute window.
      // Prepared images additionally require the exact pristine receipt.
      const windowDraft=canApplyState(data.report.state)&&validReviewDigest(data.review_digest)&&
        epoch===previewEpoch.current&&startedAt&&receivedAt?
        {target,startedAt,receivedAt,remainingMs:setupReviewLimitMs}:null;
      const setupReviewWindow=windowDraft&&bridgePreviewRemaining(windowDraft,receivedAt,startedAt)>0?windowDraft:null;
      // Compare validated version identifiers and fixed labels, never approval material.
      const snapshot={
        Identity:target.target_revision||"unverified",
        Platform:platformObservation(data.report),
        Version:validDebianVersion(data.report.server_version)?data.report.server_version:"unknown",
        Connector:data.connector_route==="authenticated_same_daemon"&&target.connector_profile&&target.connector_profile===data.connector_profile?"matched":"unconfirmed",
        Incus:preflightRow(data.host_preflight,"incus",incusPreflight,data.report.state).join(" "),
        ZFS:preflightRow(data.host_preflight,"zfs",zfsPreflight,data.report.state).join(" "),
        Monitor:preflightRow(data.host_preflight,"monitor",monitorPreflight,data.report.state).join(" "),
        Backend:["dir","zfs"].includes(data.report.root_storage_driver)?data.report.root_storage_driver:"unverified",
        Bridge:data.report.state==="pristine_missing_dnsmasq"?"missing":"check current inspection",
        Candidate:bridgePreview?[bridgePreview.version,bridgePreview.architecture,bridgePreview.archiveVerified].join(" "):"unverified"
      };
      const previous=previousInspection.current.get(id);
      const changed=dependencyChanges(previous,snapshot);
      previousInspection.current.set(id,snapshot);
      setReview({...data,bridgePreview,setupReviewWindow,dependencyReview:previous?changed:null});
    }catch(e){
       if(active.current===controller){
         if(change)latchHold(body.target_id);
         setMessage(bridgeChange?"Package request outcome unavailable. Check the receipt without installing; do not replay the request."
           :bridge?"No verified bridge package information is available. No installation request was sent."
           :change?"Outcome unknown. Reload target status, then inspect. Do not replay a lost request."
           :cleanBaseline&&action==="inspect"?"The prepared host could not be verified. Preserve it; initialization is not offered.":String(e.message));
       }
     }
    finally{clearTimeout(timer);if(active.current===controller){active.current=null;setBusy(false);}}
  }
  return <section id="incus-preparation" aria-label="Install or configure Incus"><h4>Install or configure Incus</h4>
    <p>Use a separately approved administrator SSH credential for this step. Supported recipe: Debian 13 with systemd. By default no remote listener or trust is created. A private connector is configured only if explicitly shown below and only during a fresh initialization. This does not enroll capacity or start runners.</p>
    <HardwareGuide/>
    {sshObservation && <p>Inventory · {sshObservation.target.id} · {new Date(sshObservation.inventory.observed_at).toLocaleString()} · {sshObservation.inventory.logical_cpus??"Unknown"} logical CPUs · {sshObservation.inventory.available_ram_mib??"Unknown"} MiB available memory · {sshObservation.inventory.root_available_mib??"Unknown"} MiB free on root.
      {" "}{!targets.length?"Load setup targets to compare the SSH destination and public key.":
      matchingTarget&&target===matchingTarget?"The inspected SSH identity matches this setup target. Review its separate administrator credential.":
      matchingTarget?"The inspected identity matches "+matchingTarget.target_id+". Select that setup target to continue.":
      "No unique pinned setup match. The infrastructure administrator must independently configure the destination and key. Do not transfer this observation to another target."}
      {" "}Discover the verified Incus pool before calculating a runner budget.</p>}
    <p>Ubuntu or another operating system · Preserve administrator-managed installations. This package recipe requires Debian 13. For an independently prepared compatible Incus daemon, <a href="#server-discovery">inspect the approved connector</a> before reviewing enrollment.</p>
    <details><summary>Choose a setup path</summary>
      <p>Administrator preparation · Confirm the independent host key, noninteractive sudo, Python 3 and access to the local Incus socket. For package installation check python3-apt and the signed Debian package index. Have the administrator review any necessary base OS upgrades separately.</p>
      <p>Inspection only · Load the pinned target and inspect. Stop before approving any change. A monitoring connection cannot accept placements.</p>
      <p>Fresh host · Inspect first. Review supported package and initialization changes with the host administrator. After an interruption, reload status and verify receipts before continuing.</p>
      <p>Existing Incus · Preserve the installation. Match the connector to the observed daemon and read the existing enrollment before adding a server.</p>
    </details>
    <label>Incus setup token <input type="password" autoComplete="off" ref={token} disabled={busy}/></label>
    <button type="button" disabled={busy} onClick={()=>send("list")}>Load targets and installation status</button>
    <label>Incus setup target <select value={id} disabled={busy} onChange={e=>{token.current.value="";setID(e.target.value);setReview(null);setBridgePlan(null);setBridgeRefusal(null);setBridgeApproved(false);setApproved(false);setMessage("");onDiscoveryHint?.(null);}}><option value="">Choose a pinned server</option>{targets.map(t=><option key={t.target_id}>{t.target_id}</option>)}</select></label>
    {target&&<><p>Destination: {target.admin_user}@{target.address}:{target.port}. Host pin: <code>{target.host_key}</code>. Administrator key: <code>{target.admin_key_fingerprint}</code>. Recipe: <code>{target.recipe_sha256}</code>.</p>
    {target.bootstrap&&<p>Fresh host connector: create restricted project <code>{target.bootstrap.project}</code>; attach the verified minimal root pool and managed bridge to its default profile; trust only the client certificate <code>{target.bootstrap.client_certificate_sha256}</code> in this project; then bind the Incus HTTPS listener to <code>{target.bootstrap.listen}</code>. This client can manage resources in the project, not on the entire host. The private key never goes to the server. Existing setups are not modified.</p>}
    {cleanBaseline&&<p>Prepared clean-image target. This route checks for an existing pristine Incus installation and does not install packages.</p>}
    <p>Last installation: {installationStatus(target)}</p>
    {setupProgress(target)&&<p role="status">{setupProgress(target)}</p>}
    <AttemptHistory target={target}/>
    {following ? <button type="button" onClick={()=>active.current?.abort()}>Stop following receipt</button> :
      (held||target.running) && validReviewDigest(target.last_attempt?.review_digest) &&
      <button type="button" disabled={busy} onClick={followReceipt}>Follow installation receipt for up to two minutes</button>}
    <details>
      <summary>Resume interrupted setup</summary>
      <ol>
        <li>Reload targets and installation status. Match the original host pin and recipe. If either changed, stop and review the identity with the operator.</li>
        <li>{target.running?"Wait for the running operation to finish, then reload status.":held?"Keep the installation hold. Verify the original receipt if offered or ask the operator to reconcile the attempt.":"Check the original installation outcome before starting a new review."} For an interrupted bridge package change, read its separate receipt. Never repeat a request because its reply is missing.</li>
        <li>Inspect again. Compare the daemon, bridge, storage and monitor with the previous evidence. Preserve existing services and pools. A fresh inspection alone cannot resolve a held operation.</li>
        <li>After resolving outstanding operations, verify the connector and read back any disabled enrollment. Check each repository and pool before requesting a missing link.</li>
      </ol>
    </details>
    {held&&<p>{holdMessage} {target.completed_setup_recovery_available===true
      ? "Verify the original completed setup receipt below."
      : "Ask the host operator to reconcile the original setup attempt."}</p>}
    {held&&target.completed_setup_recovery_available===true&&<button type="button" disabled={busy||target.running} onClick={()=>send("recover_completed_setup")}>Verify original completed setup receipt</button>}
    {!review&&<SetupWorkflow workflow={target.workflow}/>}
    <button type="button" disabled={busy||target.running} onClick={()=>send("inspect")}>Inspect host without installing</button></>}
    {review&&<><h5>Read-only host observation</h5><SetupWorkflow workflow={review.workflow} matched={Boolean(matchedProfile)}/><p>{(cleanBaseline?cleanBaselineSummary:states)[review.report.state]} {(!cleanBaseline||review.report.state!=="missing")&&review.report.server_version&&(review.report.state==="missing"?"Debian package candidate: ":"Daemon version: ")+review.report.server_version+"."}</p>
    <p>Platform check · {platformObservation(review.report)} {typeof review.report.native_architecture==="string"&&/^[a-z0-9][a-z0-9-]{0,31}$/.test(review.report.native_architecture)&&<>Package architecture · <code>{review.report.native_architecture}</code>.</>}</p>
    {review.dependencyReview&&<p role="status">{review.dependencyReview.length?
      "Changed since previous inspection · "+review.dependencyReview.join(", ")+". Review current prerequisites with the host operator. Prior approvals cannot be reused.":
      "No change in the reported dependency categories. Recheck current evidence before any action."}</p>}
    <HostPreflight preflight={review.host_preflight} incusState={review.report.state} rootDriver={review.report.root_storage_driver}/>
    {review.report.state!=="configured"&&!held&&<p>
      <strong>Next step.</strong> {reviewAvailable
        ? "Review the pinned setup changes below and apply only after approval."
        : review.report.state==="pristine_missing_dnsmasq"&&target?.bridge_apply_configured===true
          ? "Check the reviewed bridge prerequisite below before requesting another setup review."
          : "Keep the host as it is and review the Incus and connector evidence with the host operator."}
    </p>}
    {review.report.state==="configured"&&<p>Default profile root storage {typeof review.report.root_storage_driver==="string" && /^[a-z][a-z0-9-]{0,31}$/.test(review.report.root_storage_driver)
      ? <><code>{review.report.root_storage_driver}</code>.</>
      : "could not be verified."}
      {review.report.root_storage_driver==="dir"&&" Guarded dir placement is held. Keep the existing pool under native management. Guarded dir requires a dedicated private allocation and independent custody."}
      {review.report.root_storage_driver==="zfs"&&" Guarded ZFS scaling requires separate storage qualification."}</p>}
    {review.report.state==="pristine_missing_dnsmasq"&&(showPreview?
      <p>Reviewed Debian candidate: <code>dnsmasq-base {preview.version} ({preview.architecture})</code>.
        {preview.archiveVerified&&" The local archive matched the reviewed checksum."} The package state still needs verification. Nothing was installed or approved.</p>:
      <><p>No current reviewed Debian candidate for this inspection.</p><BridgeAPTHint hint={review.report.bridge_apt_hint}/></>)}
    {review.report.state==="configured"&&(held||bridgeUnresolved)&&<p>Connector handoff is unavailable while installation is on hold. Placement is not enabled.</p>}
    {review.report.state==="configured"&&!held&&!bridgeUnresolved&&<p>Controller connection: {matchedProfile?"authenticated and matched to this server via "+matchedProfile:["unavailable_or_mismatch","authenticated_same_daemon"].includes(review.connector_route)?"could not verify that the configured profile connects to this server":"no verified connector profile supplied"}. Placement is not enabled. {matchedProfile?<a href="#server-discovery" onClick={e=>{if(!e.altKey&&!e.ctrlKey&&!e.metaKey&&!e.shiftKey)onDiscoveryHint?.(matchedProfile);}}>Continue to server discovery and disabled host enrollment</a>:"Verify the configured connector identity before continuing."}</p>}
    {matchedProfile&&!held&&!bridgeUnresolved&&<ol>
      <li>Load the suggested connector in discovery. Check its existing binding and original enrollment receipt before creating a disabled host.</li>
      <li>Ask the administrator to commission the monitor if needed. Inspect again and <a href="#server-progress">check enrollment and monitor adoption</a> for the exact ledger host. Verify fresh observations from this machine.</li>
      <li>Check the original repository and disabled pool receipts. Review group membership and <a href="#scaling-limits">scaling limits</a> before any separate activation.</li>
    </ol>}
    {!cleanBaseline&&canApplyState(review.report.state)&&validReviewDigest(review.review_digest)&&!setupReviewWindow&&<p>Setup review expired. Inspect again and approve a fresh plan.</p>}
    {cleanBaseline&&review.report.state==="pristine"&&!reviewAvailable&&<p>No current prepared initialization is offered. Inspect again or review any reported hold. Nothing was installed.</p>}
    {reviewAvailable&&<><h5>Changes awaiting approval</h5>
    <p>Target <code>{id}</code> · Review digest <code>{review.review_digest}</code>. Review expires by {new Date(setupReviewWindow.startedAt.wall+setupReviewLimitMs).toLocaleTimeString()}. Initialization can create local storage, a bridge and default profile devices. After submission reload status and match this digest before inspecting again.</p>{cleanBaseline?<p>Prepared initialization only: run <code>incus admin init --minimal</code> on this pinned host while Incus is pristine. No APT commands or package changes are part of this initialization. Re-enter the setup token to apply. This does not enroll capacity or start runners.</p>:<p>Fixed recipe: {review.report.state==="missing"&&<><code>apt-get install incus={review.report.server_version}</code>, then verify the daemon is pristine. </>}<code>incus admin init --minimal</code> runs only while pristine. No custom commands are accepted here. Re-enter the setup token to apply. Installation changes the pinned host; it does not elevate inventory credentials, enroll capacity or start runners.</p>}
    <label><input type="checkbox" checked={approved} onChange={e=>setApproved(e.target.checked)}/> {cleanBaseline?"I approve only the reviewed prepared initialization on this pinned host.":"I approve these host changes for the pinned target above."}</label>
    <button type="button" disabled={busy||!approved} onClick={()=>send("apply")}>Apply reviewed Incus setup</button></>}</>}
    {target?.bridge_apply_configured===true&&<BridgePackage target={target} plan={bridgePlan} refusalCode={bridgeRefusal} busy={busy} blocked={bridgeBlocked}
      status={bridgeStatus} approved={bridgeApproved} onApprove={setBridgeApproved} onSend={send}/>}
    {hasRepoOrigin(target)&&<ReviewedRepositoryOrigin key={"origin-"+target.target_id} target={target} blocked={busy||target.running===true||held||bridgeUnresolved}
      attempt={Object.hasOwn(originAttempts,target.target_id)?originAttempts[target.target_id]:null} onAttempt={(targetID,attempt)=>setOriginAttempts(previous=>({...previous,[targetID]:attempt}))}/>}
    {Array.isArray(scopeIDs)&&<label>Commissioned native repository
      <select value={selectedRepository} onChange={e=>setScopeSelection({target:id,repository:e.target.value})}>
        <option value="">Select a repository</option>
        {scopeIDs.filter(linkUUID).map(repo=><option key={repo} value={repo}>{repo}</option>)}
      </select></label>}
    {hasStockHandoff(stockTarget)&&<StockRepositoryHandoff key={"handoff-"+stockKey} target={stockTarget} blocked={busy||target.running===true||held||bridgeUnresolved}/>}
    {hasStockStage(stockTarget)&&<ReviewedDisabledStage key={"stage-"+stockKey} target={stockTarget} blocked={busy||target.running===true||held||bridgeUnresolved}
      attempt={stockAttempts[stockKey]} onAttempt={(_,attempt)=>setStockAttempts(previous=>({...previous,[stockKey]:attempt}))}/>}
    {hasGroupStage(target)&&<ReviewedDisabledStage group key={"group-"+target.target_id} target={target} blocked={busy||target.running===true||held||bridgeUnresolved}
      attempt={Object.hasOwn(groupAttempts,target.target_id)?groupAttempts[target.target_id]:null} onAttempt={(targetID,attempt)=>setGroupAttempts(previous=>({...previous,[targetID]:attempt}))}/>}
    {hasDormantLinkage(target)&&<DormantLinkage key={target.target_id} target={target} blocked={busy||target.running===true||held||bridgeUnresolved}
      attempt={Object.hasOwn(linkAttempts,target.target_id)?linkAttempts[target.target_id]:null} onAttempt={(targetID,attempt)=>setLinkAttempts(previous=>({...previous,[targetID]:attempt}))}/>}
    {message&&<p role="status">{message}</p>}
  </section>
}

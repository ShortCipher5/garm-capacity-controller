import {validatePolicyCapStatus} from "./policy-cap-status.js";
const hash = (v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
const object = (v) => v && typeof v === "object" && !Array.isArray(v);
const integer = (v) => Number.isSafeInteger(v) && v >= 0;
const string = (v) => typeof v === "string";
// Editable target identities must be unambiguous within each endpoint namespace.
const uniqueSettingsIDs = (rows) => rows.every(row => object(row) && string(row.id) && row.id.length > 0) && new Set(rows.map(row => row.id)).size === rows.length;
// Older observations may omit both owner fields. Never infer ownership from
// pool/provider names; present that case as unknown, not an authorization.
function validInventoryOwner(pool) {
  if (pool.owner_kind === undefined) return pool.owner_id === undefined;
  if (pool.owner_kind === "unknown") return pool.owner_id === undefined;
  return ["repository", "organization", "enterprise"].includes(pool.owner_kind) &&
    typeof pool.owner_id === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(pool.owner_id);
}
function validInventoryTags(tags) {
  return Array.isArray(tags) && tags.length <= 100 && new Set(tags).size === tags.length &&
    tags.every(tag => typeof tag === "string" && tag.length > 0 &&
      new TextEncoder().encode(tag).length <= 256 && !/[\u0000-\u001f\u007f-\u009f]/.test(tag));
}
export function validateGarm(value) {
  if (!object(value) || !object(value.settings) || typeof value.settings.writes_enabled !== "boolean" || typeof value.history_truncated !== "boolean" || typeof value.settings_available !== "boolean" || typeof value.writes_enabled !== "boolean" || typeof value.write_blocked !== "boolean" ||
    !Array.isArray(value.history) || value.history.length>25 || !value.history.every((e)=>object(e)&&[e.request_id,e.kind,e.target,e.state,e.reason,e.created_at].every(string)&&["pending","unknown","confirmed","rejected"].includes(e.state)&&Number.isFinite(Date.parse(e.created_at))&&object(e.before)&&object(e.desired)&&(e.result===undefined||object(e.result))) ||
    !Array.isArray(value.settings.pools) || !Array.isArray(value.settings.repositories) ||
    value.settings.pools.length + value.settings.repositories.length > 1000 || !uniqueSettingsIDs(value.settings.pools) || !uniqueSettingsIDs(value.settings.repositories) ||
    !value.settings.pools.every((p) => object(p) && [p.id,p.provider_name].every(string) && hash(p.fingerprint) && typeof p.enabled === "boolean" && [p.priority,p.max_runners,p.min_idle_runners,p.generation].every(integer) && Array.isArray(p.tags) && p.tags.every(string)) ||
    !value.settings.repositories.every((r) => object(r) && [r.id,r.owner,r.name].every(string) && ["","pack","roundrobin"].includes(r.pool_balancing_type) && hash(r.fingerprint)) ||
    (value.pending !== undefined && (!object(value.pending) || ![value.pending.request_id,value.pending.kind,value.pending.target].every(string) || !Number.isFinite(Date.parse(value.pending.started_at)) || (value.pending.state !== undefined && !["pending","unknown"].includes(value.pending.state)) || (value.pending.resolution_available !== undefined && typeof value.pending.resolution_available !== "boolean")))) {
    throw new Error("The server returned unsupported Garm management settings.");
  }
  if (value.repository_preactivation_review_available !== undefined &&
      (value.repository_preactivation_review_available !== true || value.discovery_only || value.writes_enabled || value.settings.writes_enabled || value.maximum_reduction_only)) {
    throw new Error("The server returned unsupported repository preactivation availability.");
  }
  if (value.disabled_pool_stage_review_available !== undefined &&
      (value.disabled_pool_stage_review_available !== true || value.discovery_only || value.writes_enabled ||
       value.settings.writes_enabled || value.maximum_reduction_only)) {
    throw new Error("The server returned unsupported disabled-pool stage availability.");
  }
  if(value.policy_cap_reconciler!==undefined)validatePolicyCapStatus(value.policy_cap_reconciler);
  if(value.managed_history_available!==undefined && typeof value.managed_history_available!=="boolean")throw new Error("The server returned unsupported managed writer history availability.");
  if (value.pending?.original_ack_readback_available !== undefined &&
      (value.pending.original_ack_readback_available !== true ||
       value.pending.registration_origin_recovery !== "recent_history_ack_readback_unconfirmed" ||
       value.pending.kind !== "repository" || value.write_blocked !== true || value.writes_enabled ||
       value.settings.writes_enabled || value.pending.resolution_available !== false ||
       !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value.pending.request_id) ||
       !["pending", "unknown"].includes(value.pending.state))) {
    throw new Error("The server returned unsupported original registration recovery availability.");
  }
  if (value.pending?.original_receipt_required !== undefined &&
      (value.pending.original_receipt_required !== true || value.pending.kind !== "pool" ||
       value.write_blocked !== true || value.pending.resolution_available !== false ||
       !["pending", "unknown"].includes(value.pending.state))) {
    throw new Error("The server returned an unsupported Garm recovery requirement.");
  }
  if(value.maximum_reduction_only!==undefined && (typeof value.maximum_reduction_only!=="boolean" || (value.maximum_reduction_only && (value.settings.repositories.length!==0 || value.pending?.resolution_available===true))))throw new Error("The server returned unsupported restricted Garm management mode.");
  if(value.discovery_only!==undefined && (typeof value.discovery_only!=="boolean" || (value.discovery_only && (value.writes_enabled || value.settings.writes_enabled || value.settings_available || value.settings.pools.length || value.settings.repositories.length))))throw new Error("The server returned unsupported discovery-only state.");
  if(value.pool_inventory!==undefined){
    const inv=value.pool_inventory;
    if(!object(inv)||!Array.isArray(inv.pools)||inv.pools.length>10000||!Array.isArray(inv.missing_configured_pool_ids)||!inv.missing_configured_pool_ids.every(string)||new Set(inv.missing_configured_pool_ids).size!==inv.missing_configured_pool_ids.length||new Set(inv.pools.map(p=>p?.id)).size!==inv.pools.length||!inv.pools.every(p=>object(p)&&[p.id,p.provider_name].every(string)&&validInventoryOwner(p)&&p.fingerprint===""&&hash(p.discovery_fingerprint)&&typeof p.configured==="boolean"&&typeof p.enabled==="boolean"&&[p.priority,p.max_runners,p.min_idle_runners,p.generation].every(integer)&&p.min_idle_runners<=p.max_runners&&validInventoryTags(p.tags))||inv.missing_configured_pool_ids.some(id=>inv.pools.some(p=>p.id===id)))throw new Error("The server returned unsupported Garm pool inventory.");
  }
  if(value.scaleset_inventory!==undefined){
    const inv=value.scaleset_inventory;
    if(!object(inv)||!Array.isArray(inv.scalesets)||inv.scalesets.length>10000||new Set(inv.scalesets.map(s=>s?.id)).size!==inv.scalesets.length||!inv.scalesets.every(s=>object(s)&&integer(s.id)&&s.id>0&&(s.desired_runner_count===undefined||integer(s.desired_runner_count))&&[s.name,s.provider_name].every(v=>string(v)&&v.length>0)&&validInventoryOwner(s)&&hash(s.discovery_fingerprint)&&typeof s.enabled==="boolean"&&[s.max_runners,s.min_idle_runners,s.generation].every(integer)&&s.min_idle_runners<=s.max_runners&&["pending_create","created","error","pending_delete","pending_force_delete"].includes(s.state)&&validInventoryTags(s.tags)))throw new Error("The server returned unsupported Garm scaleset inventory.");
  }
  return value;
}
// The authenticated endpoint returns exact scoped facts. Project only the
// observation timestamp into UI state, never identity or fingerprint fields.
export function validateDisabledPoolStageReview(value) {
  const uuid = id => typeof id === "string" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(id) &&
    id !== "00000000-0000-0000-0000-000000000000";
  const shortText = text => typeof text === "string" && text.length > 0 &&
    new TextEncoder().encode(text).length <= 256 && !/[\u0000-\u001f\u007f-\u009f]/.test(text);
  if (!object(value) || Object.keys(value).length !== 11 || !uuid(value.request_id) ||
      !uuid(value.repository_id) || !uuid(value.pool_id) || !shortText(value.provider_name) ||
      !shortText(value.forge_endpoint) ||
      !["native-disabled-repository-pool-v1", "stock-disabled-repository-pool-v1"].includes(value.protocol) ||
      !hash(value.pool_fingerprint) || !hash(value.spec_fingerprint) ||
      value.pool_disabled !== true || value.activation_allowed !== false ||
      typeof value.observed_at !== "string" ||
      !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,9})?Z$/.test(value.observed_at) ||
      !Number.isFinite(Date.parse(value.observed_at)) ||
      new Date(value.observed_at).toISOString().slice(0, 19) !== value.observed_at.slice(0, 19)) {
    throw new Error("The server returned unsupported disabled-pool stage evidence.");
  }
  return {observed_at: value.observed_at};
}
export function validateRepositoryPreactivation(value) {
  if (!object(value) || Object.keys(value).length !== 4 || value.registration_acknowledged !== true ||
      value.pool_disabled !== true || value.activation_allowed !== false ||
      typeof value.pool_observed_at !== "string" || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]{1,9})?Z$/.test(value.pool_observed_at) ||
      !Number.isFinite(Date.parse(value.pool_observed_at))) {
    throw new Error("The server returned unsupported repository preactivation evidence.");
  }
  return value;
}
export async function confirmOriginalRegistrationReadback(token, requestID, /** @type {import("./client.js").FetchOptions} */ {signal, fetcher = globalThis.fetch} = {}) {
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error("Enter the separate 64-character management token.");
  if (typeof requestID !== "string" || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(requestID) ||
      requestID === "00000000-0000-0000-0000-000000000000") throw new Error("Refresh and review the original request.");
  let response;
  try {
    response = await fetcher.call(globalThis, "/admin/api/v1/garm/repository-original-ack-readback", {
      method:"POST", headers:{Authorization:"Bearer "+token, "If-Match":'"'+requestID+'"', Accept:"application/json"},
      signal, credentials:"omit", cache:"no-store", redirect:"error",
    });
  } catch {
    throw new Error("Local recovery result not confirmed. Refresh journal status.");
  }
  if (response.status === 401) throw new Error("Management token rejected.");
  if (response.status === 412) throw new Error("Original request changed. Refresh journal status.");
  if (!response.ok || signal?.aborted) throw new Error("Local recovery result not confirmed. Refresh journal status.");
  let view;
  try { view=await response.json(); } catch { throw new Error("Local recovery result not confirmed. Refresh journal status."); }
  if (signal?.aborted || !object(view) || Object.keys(view).length!==2 ||
      view.recorded_original_ack_readback!==true || view.activation_allowed!==false) {
    throw new Error("Local recovery result not confirmed. Refresh journal status.");
  }
  return view;
}
export async function applyGarmChange(token, kind, change, /** @type {import("./client.js").FetchOptions} */ { signal, fetcher = globalThis.fetch } = {}) {
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error("Enter the separate 64-character management token.");
  if (!["pool","repository"].includes(kind)) throw new Error("Unsupported management action.");
  let response;
  try {
    response = await fetcher.call(globalThis, `/admin/api/v1/garm/${kind}`, { method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json" }, body: JSON.stringify(change), credentials: "omit", cache: "no-store", redirect: "error", signal });
  } catch { throw new Error("Garm change outcome unknown. Refresh journal status. Do not submit another change. No automatic retry was made."); }
  if (response.status === 401) throw new Error("Management token rejected. The read token cannot authorize changes.");
  if (response.status === 409) throw new Error("Garm settings changed or another change is pending. Refresh settings and journal status before reviewing again.");
  if (response.status === 400) throw new Error("Unsupported or unsafe Garm change rejected.");
  if (response.status === 404) throw new Error("Garm writes are disabled on this server.");
  if (!response.ok) throw new Error("Garm change outcome unavailable. Refresh journal status. Do not retry the write.");
  try { if ((await response.json()).recorded_confirmed !== true) throw new Error(); }
  catch { throw new Error("Garm change confirmation unavailable. Refresh journal status. Do not retry the write."); }
}
export async function resolveGarmPending(token, requestID, /** @type {import("./client.js").FetchOptions} */ { signal, fetcher = globalThis.fetch } = {}) {
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error("Enter the separate 64-character management token.");
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(requestID)) throw new Error("Unsupported pending request identity.");
  let response;
  try {
    response = await fetcher.call(globalThis, "/admin/api/v1/garm/resolve", { method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json" }, body: JSON.stringify({ request_id: requestID }), credentials: "omit", cache: "no-store", redirect: "error", signal });
  } catch { throw new Error("Garm resolution outcome unknown. Refresh journal status. Do not submit another resolution. No automatic retry was made."); }
  if (response.status === 401) throw new Error("Management token rejected. The read token cannot authorize changes.");
  if (response.status === 409) throw new Error("No matching pending Garm pool write. Refresh journal status.");
  if (response.status === 503) throw new Error("Garm write outcome still unknown. The pending entry is retained; do not retry blindly.");
  if (response.status === 404) throw new Error("Garm writes are disabled on this server.");
  if (!response.ok) throw new Error("Garm resolution unavailable. Refresh journal status.");
  try { if ((await response.json()).recorded_confirmed !== true) throw new Error(); }
  catch { throw new Error("Garm resolution confirmation unavailable. Refresh journal status."); }
}

const repoUUIDRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export async function fetchRepositoryLifecycle(token, repositoryID, /** @type {import("./client.js").FetchOptions & {poolRecipeID?: string}} */ { signal, poolRecipeID = "", fetcher = globalThis.fetch } = {}) {
  if (!repoUUIDRe.test(repositoryID)) throw new Error("Invalid repository UUID.");
  if (poolRecipeID && !repoUUIDRe.test(poolRecipeID)) throw new Error("Invalid pool recipe.");
  const query = poolRecipeID ? "?pool_recipe_id="+poolRecipeID : "";
  const response = await fetcher.call(globalThis, `/admin/api/v1/garm/repository-lifecycle/${repositoryID}${query}`, {
    method: "GET",
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
    credentials: "omit",
    cache: "no-store",
    redirect: "error",
    signal,
  });
  if (response.status === 401) throw new Error("Read token rejected.");
  if (!response.ok) throw new Error("Repository lifecycle details are unavailable.");
  const view = await response.json();
  if ((view?.stock_handoff?.pool_recipe_id || "")!==poolRecipeID || (view?.pool_recipes!==undefined &&
      (!Array.isArray(view.pool_recipes) || view.pool_recipes.length>32 || view.pool_recipes.some(r=>!r || (r.id!=="" && !repoUUIDRe.test(r.id)) || typeof r.host!=="string" || !r.host))) ||
      view?.repository_id !== repositoryID || !Number.isSafeInteger(view.policy_revision) ||
      !Array.isArray(view.pools) || !Array.isArray(view.groups) || !Array.isArray(view.unlink_blockers)) {
    throw new Error("Repository lifecycle identity or policy details could not be verified.");
  }
  return view;
}

export function pauseRepositoryClaims(token, request, options) {
  return changeRepositoryClaims("pause", token, request, options);
}

export function resumeRepositoryClaims(token, request, options) {
  return changeRepositoryClaims("resume", token, request, options);
}

async function changeRepositoryClaims(action, token, { revision, repository_id, reason }, /** @type {import("./client.js").FetchOptions} */ { signal, fetcher = globalThis.fetch } = {}) {
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error("Enter the separate 64-character management token.");
  const response = await fetcher.call(globalThis, "/admin/api/v1/garm/repository-"+action, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ revision, repository_id, reason }),
    credentials: "omit",
    cache: "no-store",
    redirect: "error",
    signal,
  });
  if (response.status === 401) throw new Error("Management token rejected.");
  if (response.status === 409) throw new Error("Broker policy changed; refresh repository lifecycle before retrying.");
  if (response.status === 422) throw new Error("The saved limits are unavailable. Review this repository in scaling policy.");
  if (!response.ok) throw new Error("Repository placement change could not be confirmed. Inspect this repository and its audit history before making another change.");
  const receipt = await response.json();
  if (receipt?.repository_id !== repository_id || receipt.policy_revision !== revision + 1 || receipt.paused !== (action === "pause")) {
    throw new Error("Repository placement receipt did not match. Inspect this repository before making another change.");
  }
  return receipt;
}

export async function unlinkRepository(token,
  /** @type {{ revision: number, repository_id: string, reason: string, dormant_revision?: number, pool_id?: string, pool_recipe_id?: string }} */
  { revision, repository_id, reason, dormant_revision,pool_id,pool_recipe_id }, /** @type {import("./client.js").FetchOptions} */ { signal, fetcher = globalThis.fetch } = {}) {
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error("Enter the separate 64-character management token.");
  const response = await fetcher.call(globalThis, "/admin/api/v1/garm/repository-unlink", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ revision, repository_id, reason, dormant_revision,pool_id,pool_recipe_id }),
    credentials: "omit",
    cache: "no-store",
    redirect: "error",
    signal,
  });
  if (response.status === 401) throw new Error("Management token rejected.");
  if (response.status === 409) throw new Error("Broker policy changed; refresh repository lifecycle before retrying.");
  if (response.status === 422) throw new Error("Repository unlink blocked: pause claims and clear active charges, live inventory, and server group links first.");
  if (!response.ok) throw new Error("Repository unlink failed.");
  const view = await response.json();
  if (dormant_revision && (view?.unlinked !== true || view.repository_id !== repository_id || view.dormant_revision !== dormant_revision || (pool_recipe_id && (view.pool_recipe_id!==pool_recipe_id || view.pool_id!==pool_id)))) {
    throw new Error("The inactive link withdrawal could not be verified. Refresh status.");
  }
  if (!dormant_revision && (view?.unlinked !== true || view.repository_id !== repository_id ||
      view.policy_revision !== revision + 1 || view.garm_registration_untouched !== true || view.github_repository_untouched !== true)) {
    throw new Error("The repository unlink receipt did not match. Refresh this repository and its audit history.");
  }
  return view;
}

export async function removeGarmRepository(token, { request_id, repository_id, reason }, /** @type {import("./client.js").FetchOptions} */ { signal, fetcher = globalThis.fetch } = {}) {
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error("Enter the separate 64-character management token.");
  const response = await fetcher.call(globalThis, "/admin/api/v1/garm/repository-remove", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ request_id, repository_id, reason }),
    credentials: "omit",
    cache: "no-store",
    redirect: "error",
    signal,
  });
  if (response.status === 401) throw new Error("Management token rejected.");
  if (response.status === 501) throw new Error("Automatic GARM repository registration removal is unavailable on stock GARM v0.2.2. Unlink in the controller first, then remove the registration manually in Stock GARM (GitHub repository is never deleted).");
  if (response.status === 422) throw new Error("Unlink this repository from controller policy before removing its GARM registration.");
  if (response.status === 409) throw new Error("Upstream GARM registration removal conflicted with existing pools or runners.");
  if (!response.ok) throw new Error("Upstream GARM registration removal outcome unknown; do not retry blindly.");
  const receipt = await response.json();
  if (receipt?.protocol !== "garm-repository-origin/v1" || receipt.request_id !== request_id ||
      receipt.repository_id !== repository_id || receipt.removed !== true || receipt.github_repository_untouched !== true) {
    throw new Error("The registration removal receipt did not match this request. Verify the original request in GARM.");
  }
  return receipt;
}

export async function applyStockRepositoryLifecycle(token, action, request, /** @type {import("./client.js").FetchOptions} */ { signal, fetcher = globalThis.fetch } = {}) {
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error("Enter the separate 64-character management token.");
  if (!repoUUIDRe.test(request.repository_id) || !["link-policy", "verify-removal"].includes(action)) {
    throw new Error("Invalid repository lifecycle request.");
  }
  const response = await fetcher.call(globalThis, "/admin/api/v1/garm/repository-"+action, {
    method:"POST", headers:{Authorization:`Bearer ${token}`,"Content-Type":"application/json",Accept:"application/json"},
    body:JSON.stringify(request), credentials:"omit", cache:"no-store", redirect:"error", signal,
  });
  if (response.status===401 || response.status===403) throw new Error("Management authorization rejected.");
  if (!response.ok || signal?.aborted) throw new Error(action==="verify-removal"?
    "Native GARM removal could not be verified. Check the original registration in native GARM and refresh.":
    "The policy link could not be confirmed. Refresh lifecycle status and review the exact disabled pool assignment.");
  const view=await response.json();
  if (action === "link-policy" && request.stage_only) {
    if (view?.repository_id !== request.repository_id || view.pool_id !== request.pool_id || view.host_id !== request.host_id ||
        view.state !== "linked" || !Number.isSafeInteger(view.revision) || view.revision < 1) {
      throw new Error("The inactive link could not be verified. Refresh status.");
    }
    return view;
  }
  if (action==="link-policy" && request.new_route_review_sha256) {
    if (view?.repository_id!==request.repository_id || view.pool_id!==request.pool_id || view.host_id!==request.host_id ||
        view.review_sha256!==request.new_route_review_sha256 || !Number.isSafeInteger(view.sequence) || view.sequence<=0)
      throw new Error("The stock preparation receipt could not be verified. Reload the repository lifecycle.");
    return view;
  }
  if (view?.repository_id!==request.repository_id || (action==="verify-removal"?
    view.status!=="verified_native_removal" || !Number.isFinite(Date.parse(view.observed_at)):
    view.linked!==true || view.pool_id!==request.pool_id || view.policy_revision!==request.revision+1)) {
    throw new Error("The repository lifecycle result could not be verified. Refresh status.");
  }
  return view;
}

/** @typedef {import("./client.js").FetchOptions & {operationId?: string}} FleetOptions */

// Active writer edits use its enrolled operator client certificate as well as
// the explicit one-use management token. Credentials stay on this origin.
export async function saveFleetChange(token, generation, change, /** @type {FleetOptions} */ { signal, operationId, fetcher = globalThis.fetch } = {}) {
  if (!/^[0-9a-f]{64}$/.test(token) || !Number.isSafeInteger(generation) || generation < 1)
    throw new Error("Refresh the writer generation and enter the separate management token.");
  const operation = operationId ?? Array.from(crypto.getRandomValues(new Uint8Array(32)), byte => byte.toString(16).padStart(2, "0")).join("");
  if (!/^[a-f0-9]{64}$/.test(operation)) throw new Error("Invalid original operation ID.");
  function uncertain(message) {
    return Object.assign(new Error(message), { operationId: operation });
  }
  const response = await fetcher("/admin/api/v1/fleet-policy", {
    method: "POST", signal, mode: "same-origin", credentials: "same-origin", redirect: "error", cache: "no-store",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ generation, operation_id: operation, ...change }),
  }).catch(() => { throw uncertain("Outcome unknown. Reload the saved settings before another edit."); });
  if (response.status === 401 || response.status === 403) throw new Error("The writer requires its management token and the enrolled operator client certificate.");
  if (response.status === 409) throw new Error("The writer or saved policy changed. Reload and review the current revision.");
  if (response.status === 422) throw new Error("Change refused. Check commissioned membership, size limits and retained charges.");
  if (!response.ok) throw uncertain("Save outcome unavailable. Refresh settings and audit history.");
  const receipt = await response.json().catch(() => { throw uncertain("Unreadable writer receipt. Inspect the original operation."); });
  if (receipt?.operation_id !== operation || receipt.generation !== generation ||
      !Number.isSafeInteger(receipt.audit_sequence) || receipt.audit_sequence <= 0 || typeof receipt.replayed !== "boolean")
    throw uncertain("The writer receipt did not match this edit. Refresh the policy and audit history.");
  return receipt;
}

async function postFleetPolicy(token, generation, body, /** @type {FleetOptions & {preview?: boolean}} */ { signal, operationId, fetcher = globalThis.fetch, preview = false } = {}) {
  if (!/^[0-9a-f]{64}$/.test(token) || !Number.isSafeInteger(generation) || generation < 1)
    throw new Error("Refresh the writer generation and enter the separate management token.");
  if (!preview && !/^[a-f0-9]{64}$/.test(operationId || ""))
    throw new Error("Invalid original operation ID.");
  const response = await fetcher("/admin/api/v1/fleet-policy", {
    method: "POST", signal, mode: "same-origin", credentials: "same-origin", redirect: "error", cache: "no-store",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ generation, ...(preview ? {} : { operation_id: operationId }), ...body }),
  }).catch(() => {
    if (preview) throw new Error("Scope preview unavailable. Check the staged enrollment and writer connection.");
    throw Object.assign(new Error("Outcome unknown. Check the original policy receipt before another edit."), { operationId });
  });
  if (preview) {
    if (body.reload_enrollments && !response.ok && response.status !== 401 && response.status !== 403 && response.status !== 409)
      throw new Error("Reload incomplete. Check staged bundles, inventory readers and rollout approvals. Missing or changed approvals can suspend new work. Original charges remain.");
    if (!response.ok) throw new Error(response.status === 401 || response.status === 403
      ? "The writer requires its management token and the enrolled operator client certificate."
      : response.status === 409
        ? "The writer or saved policy changed. Reload before reviewing this scope."
        : "Preview refused. Verify the host witness, stock pool, size profile and group membership.");
    const value = await response.json().catch(() => { throw new Error("Unreadable scope preview."); });
    if (body.reload_enrollments) {
      if (value?.reloaded !== true) throw new Error("The writer did not confirm the enrollment reload.");
      return value;
    }
    if (!value?.preview || !/^[a-f0-9]{64}$/.test(value.preview.review_sha256 || ""))
      throw new Error("The writer returned an invalid scope preview.");
    return value.preview;
  }
  if (response.status === 401 || response.status === 403) throw new Error("The writer requires its management token and the enrolled operator client certificate.");
  if (response.status === 409) throw new Error("The writer, policy revision or reviewed scope changed. Reload and review again.");
  if (response.status === 422) throw new Error("Scope change refused. Drain retained runners, release lanes, pause caps, or verify fresh inventory and memberships.");
  if (!response.ok) {
    throw Object.assign(new Error("Save outcome unavailable. Check the original policy receipt."), { operationId });
  }
  const receipt = await response.json().catch(() => {
    throw Object.assign(new Error("Unreadable writer receipt. Inspect the original operation."), { operationId });
  });
  if (receipt?.operation_id !== operationId || receipt.generation !== generation ||
      !Number.isSafeInteger(receipt.audit_sequence) || receipt.audit_sequence <= 0 || typeof receipt.replayed !== "boolean") {
    throw Object.assign(new Error("The writer receipt did not match this edit. Check the original policy receipt."), { operationId });
  }
  return receipt;
}

export async function reloadFleetEnrollments(token, generation, options = {}) {
  return postFleetPolicy(token, generation, { reload_enrollments: true }, { ...options, preview: true });
}

export async function previewFleetScopeEnrollment(token, generation, draft, options = {}) {
  const preview = await postFleetPolicy(token, generation, { scope_enrollment: { draft, confirm: false } }, { ...options, preview: true });
  if (preview.action !== "enroll" || preview.group_id !== draft.group_id ||
      (preview.blockers != null && (!Array.isArray(preview.blockers) || preview.blockers.some(b => typeof b !== "string" || !b.trim()))) ||
      preview.impact?.generation !== generation || !preview.impact.group_limits || !preview.impact.host_budget ||
      !Number.isSafeInteger(preview.impact.repository_weight) || !Number.isSafeInteger(preview.impact.repository_priority) ||
      preview.impact.new_group !== !!draft.new_group || !preview.impact.readiness_reset)
    throw new Error("The writer returned an invalid enrollment preview.");
  if (preview.blockers?.length) throw new Error(preview.blockers.join(" "));
  return preview;
}

export function enrollFleetScope(token, generation, draft, reviewSha256, /** @type {FleetOptions} */ { signal, operationId, fetcher } = {}) {
  if (!/^[a-f0-9]{64}$/.test(reviewSha256 || "")) return Promise.reject(new Error("Review the scope enrollment before applying it."));
  return postFleetPolicy(token, generation, { scope_enrollment: { draft, review_sha256: reviewSha256, confirm: true } }, { signal, operationId, fetcher });
}

export async function previewFleetScopeDetachment(token, generation, change, options = {}) {
  const preview = await postFleetPolicy(token, generation, { scope_detachment: { change, confirm: false } }, { ...options, preview: true });
  if (preview.action !== "detach" || !Array.isArray(preview.blockers) || preview.blockers.some(b => typeof b !== "string" || !b) ||
      ["pool_id", "repository_id", "group_id", "host"].some(k => preview[k] !== change[k]) ||
      preview.impact?.generation !== generation || preview.impact.policy_revision !== change.revision ||
      !Number.isSafeInteger(preview.impact.charged_runners) || preview.impact.charged_runners < 0 ||
      (preview.impact.charged_runners > 0 && preview.blockers.length === 0) || !preview.impact.readiness_reset)
    throw new Error("The writer returned an invalid detachment preview.");
  return preview;
}

export function detachFleetScope(token, generation, change, /** @type {FleetOptions} */ { signal, operationId, fetcher } = {}) {
  if (!/^[a-f0-9]{64}$/.test(change?.review_sha256 || "")) return Promise.reject(new Error("Review the scope detachment before applying it."));
  return postFleetPolicy(token, generation, { scope_detachment: { change, confirm: true } }, { signal, operationId, fetcher });
}

export const scopeStatus = {
  ready_to_enable_first_birth: "Ready for first-generation reservation",
  first_birth_enabled: "First-generation reservation enabled",
  ready_to_enable: "Ready to enable",
  placements_enabled: "Placements enabled",
  repository_paused: "Repository paused. Resume its saved limits first.",
  host_disabled: "Host unavailable for placements. Inspect its mode.",
  inventory_unavailable: "Refresh the host inventory before enabling placements.",
  grants_paused: "New grants paused on this writer.",
  capacity_unavailable: "No verified capacity available.",
};

export function validateFleetScopes(value) {
  const count = n => Number.isSafeInteger(n) && n >= 0;
  const text = s => typeof s === "string" && s.length > 0;
  if (!value || !count(value.generation) || value.generation < 1 || !count(value.revision) || !Array.isArray(value.scopes))
    throw new Error("The writer returned an invalid scope revision.");
  const ids = new Set();
  for (const s of value.scopes) {
    const prospective=Object.hasOwn(s||{},"birth_receipt_sha256");
    const original=[s?.host_binding_sequence,s?.owner_binding_sequence,s?.profile_sequence];
    if (!s || ![s.host,s.group_id,s.repository_id,s.pool_id].every(text) ||
        typeof s.size_profile !== "string" || typeof s.host_mode !== "string" ||
        ![s.repository_limit,s.pool_limit,s.max_runners].every(count) || !Object.hasOwn(scopeStatus,s.status) ||
        (typeof s.activation_sequence!=="string" || !/^\d+$/.test(s.activation_sequence)) ||
        (prospective ? (!/^[a-f0-9]{64}$/.test(s.birth_receipt_sha256) || !original.every(v=>v==="")) : (!original.every(v=>typeof v==="string" && /^\d+$/.test(v)) || ["ready_to_enable_first_birth","first_birth_enabled"].includes(s.status))) ||
        typeof s.review_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(s.review_sha256) ||
        (["ready_to_enable","ready_to_enable_first_birth"].includes(s.status) && (s.pool_limit!==0 || s.max_runners<1))) throw new Error("The writer returned an incomplete scope review.");
    const key = JSON.stringify([s.host,s.group_id,s.repository_id,s.pool_id]);
    if (ids.has(key)) throw new Error("The writer returned duplicate commissioned scopes.");
    ids.add(key);
  }
  return value;
}

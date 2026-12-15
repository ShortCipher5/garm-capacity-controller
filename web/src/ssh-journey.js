// Inventory and setup are independently authorized roles. Only compare
// independently read, non-secret pins, never an entered display name.
export function matchingSetup(targets, observed) {
  if (!observed || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(observed.host_key_fingerprint)) return null;
  const matches=targets.filter(row=>row.address===observed.address && row.port===observed.port &&
    row.host_key_fingerprint===observed.host_key_fingerprint && /^[a-f0-9]{64}$/.test(row.target_revision));
  return matches.length===1?matches[0]:null;
}

export function setupProgress(row) {
  const phase=row?.progress;
  if (!row?.running || !phase || !/^[a-f0-9]{64}$/.test(phase.review_digest) ||
      phase.review_digest!==row.last_attempt?.review_digest || !Number.isFinite(Date.parse(phase.since))) return "";
  const state=phase.step==="applying_recipe"?"Applying the approved Incus recipe and checking its result":
    phase.step==="verifying_connector"?"Checking the private connector and storage before recording enrollment":"";
  return state?state+" · since "+new Date(phase.since).toLocaleString():"";
}

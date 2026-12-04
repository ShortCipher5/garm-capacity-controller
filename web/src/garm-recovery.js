const safe = (value, maximum = 256) => typeof value === "string" && value.length <= maximum && !/[\u0000-\u001f\u007f]/.test(value) ? value : "";

export function writerRecoveryState({ conflict = false, unavailable = false, uncertain = false, snapshot = null } = {}) {
  if (uncertain || snapshot?.write_blocked === true) return "unknown-write";
  // A retained conflict explains the draft block, not the latest read.
  if (unavailable) return "unavailable";
  if (conflict) return "external-change";
  return null;
}

const pendingState = value => value === "pending" || value === "unknown" ? value : "";

// This reference is display-only. Never retain the journal row or a settings snapshot.
export function historicalPendingReference(snapshot) {
  if (snapshot?.write_blocked !== true) return null;
  const {request_id, state} = snapshot.pending || {};
  if (typeof request_id !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(request_id)) return null;
  return { requestId: request_id, state: pendingState(state) || "unclassified" };
}

const registrationOriginGuidance = {
  recent_history_ack_not_recorded: "The recent journal view has no acknowledgement recorded for the original registration. It is not complete history and does not show whether a row was created. A name match cannot resolve the original request.",
  recent_history_ack_readback_unconfirmed: "The recent journal view shows a registration acknowledgement but no confirmed readback. It is not complete history or proof of the remote outcome, and cannot clear the block.",
  recent_history_unverified: "The recent journal view did not establish the expected registration evidence. Keep writes blocked and preserve the journal.",
};
const registrationOriginReason = snapshot => {
  const reason = snapshot?.pending?.registration_origin_recovery;
  return snapshot?.write_blocked === true && typeof reason === "string" && Object.hasOwn(registrationOriginGuidance, reason) ? reason : "";
};

export function canResolvePendingPoolWrite(snapshot) {
  return snapshot?.write_blocked === true && snapshot.pending?.kind === "pool" &&
    snapshot.pending.resolution_available === true && snapshot.pending.original_receipt_required !== true &&
    !registrationOriginReason(snapshot);
}

const requiresOriginalPoolReceipt = snapshot => snapshot?.write_blocked === true &&
  snapshot.pending?.kind === "pool" && snapshot.pending.original_receipt_required === true;

export function pendingWriteRecoveryGuidance(snapshot, { unavailable = false } = {}) {
  if (unavailable) {
    const guidance = "Earlier journal details are not current evidence. Keep writes blocked and refresh Garm settings before choosing a recovery action.";
    if (requiresOriginalPoolReceipt(snapshot)) {
      return `${guidance} The earlier status required an independently verified result for the original request. A matching settings read or resending the request cannot settle it.`;
    }
    return guidance;
  }
  const registrationReason = registrationOriginReason(snapshot);
  if (registrationReason) return registrationOriginGuidance[registrationReason];
  if (requiresOriginalPoolReceipt(snapshot)) {
    return "This conditional settings write can only be settled by an independently verified result for the original request. Keep writes blocked. A matching settings read or resending the request cannot settle it.";
  }
  if (canResolvePendingPoolWrite(snapshot)) {
    return "Use the existing experimental receipt-resolution action only for the recorded request. If it remains uncertain, keep it blocked.";
  }
  return "Investigate the original writer and preserve the block. Current settings alone cannot safely resolve an unresolved write.";
}

const managedClientWriteHold = snapshot => snapshot?.managed_client_write_hold === true && snapshot.pending === undefined;

// Report the evidence basis separately from the existing write-block state.
// Local uncertainty can describe a different operation than the recorded row.
export function writerRecoveryEvidence({ unavailable = false, uncertain = false, snapshot = null } = {}) {
  if (snapshot?.write_blocked === true && !unavailable) {
    if (managedClientWriteHold(snapshot)) return "managed-client-hold";
    const state = pendingState(snapshot.pending?.state);
    return state ? `durable-${state}` : "durable-unclassified";
  }
  if (uncertain) return "browser-uncertain";
  if (snapshot?.write_blocked === true) {
    if (managedClientWriteHold(snapshot)) return "historical-managed-client-hold";
    const state = pendingState(snapshot.pending?.state);
    return state ? `historical-${state}` : "historical-unclassified";
  }
  return null;
}

export function writerRecoveryEvidenceGuidance(evidence) {
  switch (evidence) {
  case "durable-pending": return "The latest journal read recorded a pending intent. This does not prove a request was sent or a worker is still active.";
  case "durable-unknown": return "The latest journal read explicitly recorded an unknown outcome. The external effect remains unresolved.";
  case "durable-unclassified": return "The latest status showed writes blocked but did not identify the source of the hold.";
  case "managed-client-hold": return "The gateway process blocked writes after an uncertain outcome. The latest supervisor status did not report a pending intent. Neither that read nor a restart proves the original outcome.";
  case "historical-managed-client-hold": return "An earlier status showed a gateway-process write hold. The latest check failed; this is historical evidence and does not settle the original outcome.";
  case "browser-uncertain": return "This browser session has an uncertain outcome without a current durable classification. An earlier read cannot settle it.";
  case "historical-pending": return "An earlier journal read recorded a pending intent. The latest check failed; this is historical, not current evidence.";
  case "historical-unknown": return "An earlier journal read recorded an unknown outcome. The latest check failed; do not infer any change.";
  case "historical-unclassified": return "An earlier status showed writes blocked. The latest check failed, so the current status is unavailable.";
  default: return "";
  }
}

// Explicit allowlist only: never export credentials, raw errors, arbitrary
// server fields, audit reasons, settings payloads or TLS material.
export function writerRecoveryReport(input = {}, now = new Date()) {
  const state = writerRecoveryState(input);
  if (!state) return null;
  const pending = input.snapshot?.pending;
  const history = Array.isArray(input.snapshot?.history) ? input.snapshot.history : [];
  const operation = value => ({ request_id: safe(value?.request_id), kind: safe(value?.kind, 32), target: safe(value?.target), state: safe(value?.state, 32), created_at: safe(value?.created_at, 64), started_at: safe(value?.started_at, 64) });
  return { format: "garm-writer-recovery/v1", captured_at: now.toISOString(), state, evidence: writerRecoveryEvidence(input),
    snapshot_freshness: input.unavailable ? "unavailable-or-stale" : "last-successful-read-not-live-proof",
    write_blocked: input.snapshot?.write_blocked === true, uncertain_session: input.uncertain === true,
    pending: pending ? { ...operation(pending), state: pendingState(pending.state),
      ...(requiresOriginalPoolReceipt(input.snapshot) && { original_receipt_required: true }) } : null, recent_operations: history.slice(0, 25).map(operation),
    note: "Diagnostic summary only. Matching current settings does not prove an unknown write failed or succeeded. Preserve the authoritative journal; do not clear, replay or bypass ownership checks." };
}

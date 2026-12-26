// A display correlation only. The writer verifies retirement and owns reuse.
const digest = value => typeof value === "string" && /^[0-9a-f]{64}$/.test(value) && !/^0+$/.test(value);
const positive = value => typeof value === "string" && /^[1-9][0-9]*$/.test(value);

export function matchedRelease(lane) {
  const receipt = lane.release;
  if (lane.state !== "released" || !receipt ||
      !["started", "assigned", "completed"].includes(lane.observed_stage)) return false;
  if (lane.observed_stage !== "started" && ![lane.run_id, lane.attempt, lane.runner_id].every(positive)) return false;
  return [lane.repository_id, lane.job_id, lane.workflow_id, lane.lane_epoch].every(positive) &&
    [lane.request_key, lane.reservation_operation, lane.allocation_sha256, lane.stock_request_key,
      lane.original_sha256, receipt.receipt_sha256, receipt.release_id, receipt.checkpoint_sha256].every(digest) &&
    lane.stock_request_key === receipt.stock_request_key &&
    lane.original_sha256 === receipt.original_sha256 &&
    lane.allocation_sha256 === receipt.allocation_sha256 &&
    typeof receipt.released_at === "string" && Date.parse(receipt.released_at) > 0;
}

// Include all identity transitions when comparing two observations. Reports
// carry the hash only. The current console supplies the human-readable label.
export function laneVersion(l) {
  return [l.host, l.pool, l.repository_id, l.job_id, l.workflow_id, l.lane_epoch,
    l.reservation_operation, l.allocation_sha256, l.observed_stage, l.original_sha256,
    l.runner_id, l.run_id, l.attempt, l.cancelled, l.stock_request_key, l.size, l.state, l.release];
}

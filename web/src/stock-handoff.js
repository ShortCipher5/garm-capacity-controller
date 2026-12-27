// Keep handoff validation identical in Servers, plan resume and policy review.
export const linkUUID = value => typeof value === "string" &&
  /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value) && value !== "00000000-0000-0000-0000-000000000000";
export const linkUTC = value => typeof value === "string" &&
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value) ? Date.parse(value) : NaN;
export const positiveInt = v => Number.isSafeInteger(v) && v > 0;
export const safeGitHubSegment = v => typeof v==="string" && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/.test(v);
export const stockStageLabel = value => typeof value==="string" && value.length<=128 && value.trim()===value && /^[ -~]+$/.test(value);

export function readStockHandoff(value, target, status) {
  const numericGitHubID=id=>typeof id==="string" && /^[1-9][0-9]{0,18}$/.test(id);
  if (value?.target!==target.target_id || value.status!==status || (target.commissionedRepository && value.repository_id!==target.commissionedRepository) || !linkUUID(value.link_id) || !linkUUID(value.repository_id) ||
      !numericGitHubID(value.github_id) || !numericGitHubID(value.github_owner_id) || !safeGitHubSegment(value.owner) ||
      !safeGitHubSegment(value.name) || !positiveInt(value.credential_id) || !stockStageLabel(value.credential_name) ||
      !stockStageLabel(value.forge_endpoint) || !Number.isFinite(linkUTC(value.credential_updated_at)) ||
      !Number.isFinite(linkUTC(value.observed_at))) return null;
  return value;
}

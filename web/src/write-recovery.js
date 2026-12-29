// Keep only the operation reference and its authorization boundary in tab
// memory. Never retain the command, credentials or review token here.
export function writeScope(cap, view) {
  if (!cap?.site || !cap.role || cap.generation !== view.generation) return "";
  return JSON.stringify([cap.site, cap.generation, cap.role, view.scope || ""]);
}

export function uncertainWrite(record, scope, view) {
  if (!scope || !record || record.scope !== scope) return "";
  // Delegated clients may share a scope. Redisplay an ID to them only when
  // the fresh, authorized journal already exposes it.
  const visible = !view.role || view.role === "fleet_admin" ||
    view.history?.some(row => row.operation === record.operation) ||
    view.requests?.some(r => r.history?.some(row => row.operation === record.operation));
  const detail = visible ? " for operation " + record.operation : "";
  return "Previous response lost. Check history" + detail +
    " before retrying. A missing entry does not prove failure.";
}

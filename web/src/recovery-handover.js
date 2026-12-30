const digest = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);

export function handover(view, order) {
  if (!digest(view.revision) || !Array.isArray(order) || !order.length || order.length > 100 ||
      new Set(order).size !== order.length || !Array.isArray(view.evidence) ||
      !order.every(id => digest(id) && view.evidence.some(row => row.reference === id))) {
    throw Error("Invalid recovery selection");
  }
  return {version: 1, revision: view.revision, offset: view.offset, order};
}

export function resumeHandover(view, record) {
  if (!record || record.version !== 1 || Object.keys(record).sort().join() !== "offset,order,revision,version" ||
      record.revision !== view.revision || record.offset !== view.offset) {
    throw Error("Refresh required");
  }
  return handover(view, record.order).order;
}

export function ageAt(observed, since) {
  const ms = Date.parse(observed) - Date.parse(since);
  return Number.isFinite(ms) && ms >= 0 ? Math.floor(ms / 1000) + " s" : "unknown";
}

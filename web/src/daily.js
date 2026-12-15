export function rateTrend(points) {
  const readings = points
    .filter((p) => Number.isFinite(p.value) && Number.isFinite(p.at))
    .sort((a, b) => a.at - b.at);
  if (readings.length < 3) return null;
  const last = readings.at(-1),
    first = readings[0];
  if (
    readings.some(
      (p, i) =>
        i > 0 &&
        (p.at <= readings[i - 1].at ||
          p.at - readings[i - 1].at > 180000 ||
          p.value >= readings[i - 1].value),
    )
  )
    return null;
  return (last.value * (last.at - first.at)) / (first.value - last.value);
}
export function incidentGroups(rows) {
  const groups = new Map();
  for (const r of rows) {
    const key = r.scope;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(r);
  }
  return [...groups];
}

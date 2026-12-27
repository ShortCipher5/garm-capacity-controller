import { digest } from "./operator-preferences.js";

export function mappingOptions(summary) {
  return (summary?.repositories || []).flatMap((r) =>
    (r.pools || [])
      .filter(
        (p) => p.pool_id && p.size_profile && p.size_profile_sequence != null,
      )
      .map((p) => ({
        repository: r.repository_id,
        pool: p.pool_id,
        profile: p.size_profile,
        revision: p.size_profile_sequence,
      })),
  );
}
export const sameMapping = (a, b) =>
  !!a &&
  !!b &&
  ["repository", "pool", "profile", "revision"].every((k) => a[k] === b[k]);

export async function matchReference(summary, alias, pool, fingerprint) {
  if (!alias.trim() || (!pool && !/^[a-f0-9]{64}$/.test(fingerprint)))
    return null;
  const options = mappingOptions(summary);
  const candidates = await Promise.all(
    options
      .filter((o) => !pool || o.pool === pool)
      .map(async (o) => ({
        ...o,
        key: await digest([
          "fleet-ref-v1",
          alias.trim(),
          o.repository,
          o.pool,
          o.profile,
          o.revision,
        ]),
      })),
  );
  const selected = candidates.filter((o) => pool || o.key === fingerprint);
  return selected.length === 1 ? selected[0] : null;
}

import React, { useState } from "react";
import { digest } from "./operator-preferences.js";
// No URL parameters. Deliberate paste into a separately authenticated console.
export function PoolHandoff({ data, summary, scopes }) {
  const [pool, choose] = useState(""),
    [reference, paste] = useState(""),
    [result, show] = useState(null);
  const [site, setSite] = useState("");
  const verified = summary && data.policy_revision === summary.policy_revision;
  const options = verified
    ? (summary.repositories || []).flatMap((r) =>
        (r.pools || []).map((p) => ({
          repository: r.repository_id,
          pool: p.pool_id,
          profile: p.size_profile,
          revision: p.size_profile_sequence,
        })),
      )
    : [];
  async function check(create) {
    try {
      const candidates = await Promise.all(
        options.map(async (o) => ({
          ...o,
          key: await digest([
            "fleet-ref-v1",
            site.trim(),
            o.repository,
            o.pool,
            o.profile,
            o.revision,
          ]),
        })),
      );
      const found = candidates.filter((o) =>
        create ? o.pool === pool : o.key === reference.trim(),
      );
      const row = found.length === 1 ? found[0] : null;
      show({ data, summary, row, create, scopes });
    } catch {
      show(null);
    }
  }
  const row =
    result?.data === data &&
    result.summary === summary &&
    result.scopes === scopes
      ? result.row
      : null;
  const matching =
    row &&
    scopes?.generation === data.fleet_policy_generation &&
    scopes?.revision === summary.broker_policy_revision
      ? scopes?.scopes.filter(
          (s) =>
            s.repository_id === row.repository &&
            s.pool_id === row.pool &&
            s.size_profile === row.profile,
        )
      : [];
  return (
    <details>
      <summary>Check a pool across consoles</summary>
      <p>
        Confirm both origins independently. Use the same private site alias on
        both consoles and transfer only the fingerprint. No credentials or
        approval travel with it. The alias is operator supplied and cannot
        attest the site.
      </p>
      <label>
        Site reference
        <input
          value={site}
          maxLength={60}
          onChange={(e) => {
            setSite(e.target.value);
            show(null);
          }}
        />
      </label>
      {!verified ? (
        <p>Refresh overview and saved capacity here first.</p>
      ) : (
        <>
          <label>
            Source pool
            <select
              value={pool}
              onChange={(e) => {
                choose(e.target.value);
                show(null);
              }}
            >
              <option value="">Select</option>
              {options.map((o) => (
                <option key={o.pool} value={o.pool}>
                  {o.repository} / {o.pool} · {o.profile}
                </option>
              ))}
            </select>
          </label>
          <button disabled={!pool || !site.trim()} onClick={() => check(true)}>
            Prepare reference
          </button>
          <label>
            Reference to verify
            <input
              value={reference}
              maxLength={64}
              onChange={(e) => {
                paste(e.target.value);
                show(null);
              }}
            />
          </label>
          <button
            disabled={!site.trim() || !reference}
            onClick={() => check(false)}
          >
            Check this console
          </button>
          {result &&
            (row ? (
              <>
                <p>
                  <code>{row.key}</code> · {row.repository} / {row.pool} ·{" "}
                  {row.profile}
                </p>
                {matching?.length ? (
                  matching.map((s) => (
                    <p key={s.host + s.group_id}>
                      {s.host} · {s.group_id} · {s.status}
                    </p>
                  ))
                ) : (
                  <p>
                    No matching writer readback. Review commissioned pools on
                    the destination.
                  </p>
                )}
              </>
            ) : (
              <p>
                Site, mapping, profile or readback changed. Refresh and prepare
                a new reference.
              </p>
            ))}
        </>
      )}
    </details>
  );
}

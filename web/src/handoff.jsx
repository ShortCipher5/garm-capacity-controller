import React, { useState } from "react";
import { mappingOptions, matchReference, sameMapping } from "./handoff.js";
// No URL parameters. Deliberate paste into a separately authenticated console.
export function PoolHandoff({ handoff, readSummary, data, summary, scopes }) {
  const [pool, choose] = useState(""),
    [reference, paste] = useState(""),
    [result, show] = useState(null);
  const [site, setSite] = useState("");
  const verified = summary && data.policy_revision === summary.policy_revision;
  const options = verified ? mappingOptions(summary) : [];
  const panel = React.useRef(null), active = React.useRef(null);
  const [busy, setBusy] = useState(false);
  React.useEffect(() => {
    if (!handoff) return;
    choose(handoff.pool);
    show(null);
    panel.current.open = true;
    panel.current.querySelector("input")?.focus();
    panel.current.scrollIntoView({block:"center"});
  }, [handoff]);
  React.useEffect(() => {
    setBusy(false);
    return () => { active.current?.abort(); active.current = null; };
  }, [data, summary, scopes, handoff]);
  const original = handoff && options.some(o=>sameMapping(o,handoff));
  function returnToRoutes() {
    const target = original && handoff.element?.isConnected ? handoff.element : document.getElementById("daily-routes");
    target?.focus();
    target?.scrollIntoView({block:"center"});
  }
  async function check(create) {
    const op = new AbortController();
    active.current = op;
    const timer = setTimeout(()=>op.abort(),15000);
    setBusy(true);
    show(null);
    try {
      // A pasted reference is a lookup hint. Re-read the destination using
      // its own authenticated reader and invalidate any stale projection.
      const current = create ? summary : await readSummary({signal:op.signal});
      const age = Date.now() - Date.parse(current.observed_at);
      if (!(age >= 0 && age < 180000) || current.policy_revision !== data.policy_revision ||
          current.broker_policy_revision !== summary.broker_policy_revision) throw Error();
      const row = await matchReference(current,site,create ? pool : "",reference.trim());
      if (active.current === op) show({data,summary,scopes,row: !op.signal.aborted && options.some(o=>sameMapping(o,row)) ? row : null,create});
    } catch {
      if (active.current === op) show({data,summary,scopes,row:null});
    } finally {
      clearTimeout(timer);
      if (active.current === op) { active.current = null; setBusy(false); }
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
    <details ref={panel} id="pool-handoff">
      <summary>Check a pool across consoles</summary>
      <p>
        Confirm both origins independently. Use the same private site alias on
        both consoles and transfer only the fingerprint. No credentials or
        approval travel with it. The alias is operator supplied and cannot
        attest the site.
      </p>
      {handoff&&<p>{original ? "Selected from your current route list." : "Prior route changed or unavailable. Refresh capacity and reselect the intended pool."}{" "}
        <button className="quiet" type="button" onClick={returnToRoutes}>Return to filtered routes</button></p>}
      <label>
        Site reference
        <input
          disabled={busy} value={site}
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
              disabled={busy} value={pool}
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
          <button disabled={busy || !pool || !site.trim() || (pool===handoff?.pool && !original)} onClick={() => check(true)}>
            Prepare reference
          </button>
          <label>
            Reference to verify
            <input
              disabled={busy} value={reference}
              maxLength={64}
              onChange={(e) => {
                paste(e.target.value);
                show(null);
              }}
            />
          </label>
          <button
            disabled={busy || !readSummary || !site.trim() || !reference}
            onClick={() => check(false)}
          >
            Check this console
          </button>
          {busy && <p role="status">Checking the local pool mapping…</p>}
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

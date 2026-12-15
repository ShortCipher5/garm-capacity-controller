import React, { useState, useRef } from "react";
import {
  checks,
  snapshot,
  difference,
  upgrade,
  digestGroups,
} from "./shift.js";
import { downloadHistory } from "./comparisons.js";
import { routes, matchWait, elapsed } from "./operations.js";
import { describeWait } from "./operator-overview.jsx";
export function Shift({ data, summary, activity }) {
  const [alias, name] = useState(""),
    [tasks, mark] = useState([]),
    [report, show] = useState(null),
    [issue, note] = useState(""),
    [change, select] = useState([]),
    [busy, setBusy] = useState(false);
  const [minutes, group] = useState(15),
    [quiet, silence] = useState(false);
  const latest = useRef(null);
  latest.current = data;
  async function handle(file) {
    setBusy(true);
    note("");
    show(null);
    try {
      const current = await snapshot(data, summary, activity, alias, tasks);
      if (!file) {
        downloadHistory("private-shift.json", current);
        return;
      }
      if (file.size > 1500000) throw Error();
      const old = JSON.parse(await file.text()),
        rows = difference(old, current);
      if (latest.current !== data) throw Error();
      show({ old, current, rows, data, summary, activity });
    } catch {
      note(
        "Cannot compare. Check the site alias, file format, observation order and duplicate identities. Refresh and retry.",
      );
    } finally {
      setBusy(false);
    }
  }
  const waiting = activity?.rows.find((j) => j.state === "queued");
  const digest = digestGroups(data.incidents?.rows || [], minutes);
  return (
    <details id="shift-report">
      <summary>Shift handoff and recovery changes</summary>
      <p>
        Private report for an independently authenticated reviewer. Keep the
        copy disabled. This unsigned comparison neither verifies database
        consistency nor transfers writer authority. Confirm the site separately.
        Unknown originals stay charged.
      </p>
      <details>
        <summary>Incident digest · local preview</summary>
        <label>
          Group related symptoms within{" "}
          <select value={minutes} onChange={(e) => group(+e.target.value)}>
            {[5, 15, 30, 60].map((n) => (
              <option key={n} value={n}>
                {n} minutes
              </option>
            ))}
          </select>
        </label>
        <label>
          <input
            type="checkbox"
            checked={quiet}
            onChange={(e) => silence(e.target.checked)}
          />{" "}
          Rehearse quiet hours
        </label>
        <p>
          {digest.length} groups ·{" "}
          {data.incidents?.rows.filter((r) => !r.recovered).length ?? "unknown"}{" "}
          open.{" "}
          {data.incidents?.unavailable || !data.incidents
            ? "Monitor unavailable. "
            : ""}
          {waiting
            ? "Oldest observed job " +
              waiting.job +
              " · " +
              elapsed(waiting.span)
            : "No waiting job in this read."}{" "}
          Verify any link to an incident.
        </p>
        {digest.map((list) => (
          <article key={list[0].id}>
            <strong>
              {list[0].scope} · {list.length} events
            </strong>
            {list.map((r) => (
              <p key={r.id}>
                #{r.id} {r.severity} · {r.rule} ·{" "}
                {r.unknown
                  ? "Evidence missing"
                  : r.ack
                    ? "Acknowledged"
                    : "Open"}{" "}
                ·{" "}
                {quiet && r.severity !== "critical"
                  ? "Quiet preview"
                  : "Review now"}{" "}
                · {r.action}
              </p>
            ))}
          </article>
        ))}
        <a href="#incidents">Inspect individual incidents</a>
      </details>
      <label>
        Private site reference
        <input
          value={alias}
          maxLength={80}
          onChange={(e) => {
            name(e.target.value);
            show(null);
          }}
        />
      </label>
      <p>
        Use the same non-sensitive reference when reopening. Exports contain
        timestamps, scoped fingerprints, states and selected tasks. Treat them
        as private. Recent operations and observations are bounded.
      </p>
      {checks.map((k) => (
        <label key={k}>
          <input
            type="checkbox"
            checked={tasks.includes(k)}
            onChange={(e) =>
              mark(
                e.target.checked ? [...tasks, k] : tasks.filter((x) => x !== k),
              )
            }
          />
          {k}
        </label>
      ))}
      <div>
        <button
          className="quiet"
          disabled={busy || !alias.trim()}
          onClick={() => handle(null)}
        >
          Export private shift report
        </button>
        <label>
          Compare shift or disabled snapshot
          <input
            type="file"
            disabled={busy || !alias.trim()}
            accept=".json"
            onChange={(e) => {
              const f = e.target.files[0];
              e.target.value = "";
              if (f) handle(f);
            }}
          />
        </label>
      </div>
      {busy && <p role="status">Comparing evidence…</p>}
      {issue && <p role="alert">{issue}</p>}
      {report &&
        (report.data !== data ||
        report.activity !== activity ||
        report.summary !== summary ? (
          <p role="status">
            Observation changed. Reopen the earlier report to compare.
          </p>
        ) : (
          <>
            <p>
              Earlier {report.old.at} · current {report.current.at}. Earlier
              operator marked {report.old.tasks.join(", ") || "no tasks"}.
              Confirm these independently.
            </p>
            <p>
              Missing sources ·{" "}
              {[
                ...new Set([...report.old.missing, ...report.current.missing]),
              ].join(", ") || "none reported"}
              . No missing row proves cleanup.
            </p>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Scope</th>
                    <th>Reference</th>
                    <th>Finding</th>
                  </tr>
                </thead>
                <tbody>
                  {report.rows.map((r) => (
                    <tr key={r.id}>
                      <td>{r.category}</td>
                      <td>{r.id.slice(0, 14)}</td>
                      <td>{r.state}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        ))}
      <details>
        <summary>Upgrade impact by changed component</summary>
        {Object.entries(upgrade).map(([key, v]) => (
          <div key={key}>
            <label>
              <input
                type="checkbox"
                checked={change.includes(key)}
                onChange={(e) =>
                  select(
                    e.target.checked
                      ? [...change, key]
                      : change.filter((x) => x !== key),
                  )
                }
              />
              {key}
            </label>
            {change.includes(key) && <p>{v}</p>}
          </div>
        ))}
        <p>
          Preserve the earlier evidence with its original site and revision.
          Recovery reviewer verifies restore compatibility. Writer operator
          reconciles custody. Owner retains the release decision under #53.
        </p>
      </details>
    </details>
  );
}
export function Triage({ data, hosts, activity, summary }) {
  const rows = activity?.rows || [],
    j = rows.find((r) => r.state === "queued");
  const [key, set] = useState(""),
    origin = useRef(null);
  const options = routes(data, summary, hosts, Date.now());
  const id = (x) =>
    JSON.stringify([x.source, x.repo, x.workflow, x.job, x.attempt, x.run]);
  const chosen = key ? rows.find((x) => id(x) === key) : j;
  const w =
    chosen && matchWait(chosen, data.fleet_summary?.recent_waits, rows)[0];
  const active = [
    ...new Set(options.filter((r) => r.fit > 0).map((r) => r.id)),
  ];
  const next =
    w?.reason === "lane_occupied"
      ? ["Writer operator", "Check original retirement", "lifecycle"]
      : !w || w.reason === "host_eligibility"
        ? [
            "Repository operator",
            "Verify workflow and pool membership",
            "commissioning",
          ]
        : ["Capacity operator", "Review proposed limits", "broker-policy"];
  function back() {
    const target = origin.current;
    if (target?.isConnected) {
      target.focus({ preventScroll: true });
      target.scrollIntoView({ block: "center" });
    } else document.getElementById("triage")?.focus();
  }
  return (
    <section className="triage" id="triage" tabIndex={-1}>
      <strong>
        {!data.admission_ready || data.guarded_inventory_hold
          ? "Check writer readiness"
          : data.incidents?.rows.some((r) => !r.recovered)
            ? "Review incidents"
            : data.incidents?.unavailable || !data.incidents
              ? "Monitoring unconfirmed"
              : "Check fleet observations"}
      </strong>
      <span>
        Budget fits ·{" "}
        {active.join(", ") ||
          (options.length ? "No confirmed fits" : "Read capacity")}{" "}
        · independent routes
      </span>
      {j && (
        <button ref={origin} className="quiet" onClick={() => set(id(j))}>
          Investigate oldest · #{j.job} · {elapsed(j.span)}
        </button>
      )}
      {key && (
        <details open>
          <summary>Delayed workflow review</summary>
          {chosen ? (
            <>
              <p>
                Repository {chosen.repo} · workflow {chosen.workflow} · job{" "}
                {chosen.job} · attempt {chosen.attempt} · {chosen.state}
              </p>
              {chosen.state === "queued" ? (
                <>
                  <p>
                    {w
                      ? describeWait(w.reason) + " Observed " + w.observed_at
                      : "No exact decision. Refresh the workflow and capacity feeds."}
                  </p>
                  {options
                    .filter((r) => w && r.p.pool_id === w.pool)
                    .map((r) => (
                      <p key={r.id}>
                        {r.id} ·{" "}
                        {r.fit > 0
                          ? r.fit + " budget fits"
                          : r.reasons.join(", ") || "At limit"}
                      </p>
                    ))}
                  <p>
                    {next[0]} · <a href={"#" + next[2]}>{next[1]}</a> ·{" "}
                    <a href="#daily-jobs">Inspect queue</a>
                  </p>
                </>
              ) : (
                <p>Current job state changed. Recheck the original decision.</p>
              )}
            </>
          ) : (
            <p role="status">
              This job is outside the latest read. Its outcome remains
              unresolved.
            </p>
          )}
          <button
            className="quiet"
            onClick={() => {
              set("");
              back();
            }}
          >
            Return to original overview
          </button>
          <a className="review-return" href="#triage">
            Return to workflow review
          </a>
        </details>
      )}
    </section>
  );
}

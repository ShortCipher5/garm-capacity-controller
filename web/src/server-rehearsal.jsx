import React, { useState } from "react";
import { replacementPlan, remaining } from "./server-rehearsal.js";
import { completeRunnerStates } from "./server-runner-states.jsx";
import { drainView } from "./lifecycle.js";
const units = (x) =>
  x
    ? [x.cpu_millis, x.ram_mib, x.disk_mib, x.runners]
        .map((n) => n ?? "—")
        .join(" / ")
    : "unknown";
export function ReplacementReview({ data, scaling }) {
  const [source, from] = useState(""),
    [target, to] = useState(""),
    [chosen, stage] = useState([]),
    [failed, outage] = useState(false),
    [minutes, duration] = useState("");
  const model = replacementPlan(data, scaling, source, target, chosen, failed);
  const original = model?.original;
  const drain = drainView(original?.drain_assessment);
  const observed =
    original && completeRunnerStates(original) ? original.runner_states : null;
  const picks = (label, value, disable, change) => (
    <label>
      {label}
      <select
        value={value}
        onChange={(e) => {
          stage([]);
          change(e.target.value);
        }}
      >
        <option value="">Choose server</option>
        {data.hosts.map((h) => (
          <option key={h.id} disabled={h.id === disable}>
            {h.id}
          </option>
        ))}
      </select>
    </label>
  );
  const windowHours =
    minutes !== "" &&
    Number.isSafeInteger(+minutes) &&
    +minutes >= 0 &&
    +minutes <= 43200
      ? +minutes / 60
      : null;
  return (
    <details className="card">
      <summary>Rehearse server replacement</summary>
      <p>
        Compare two enrolled identities, including a paused replacement. No
        route, workload, site approval or storage qualification transfers.
        Review DIR and ZFS independently.
      </p>
      <div className="daily-controls">
        {picks("Original server", source, target, from)}
        {picks("Replacement server", target, source, to)}
      </div>
      {model && (
        <>
          <p>
            CPU millicores / memory MiB / disk MiB / slots. Unbounded disk
            prevents a bounded fit estimate.
          </p>
          {[original, model.target].map((h) => (
            <p key={h.id}>
              <strong>{h.id}</strong> · {h.mode} · budget {units(h.budget)} ·
              charged {units(h.allocated)} · remaining {units(remaining(h))}
            </p>
          ))}
          <p>
            Original obligations · active {observed?.active ?? "unknown"} · idle{" "}
            {observed?.idle ?? "unknown"} · held {observed?.held ?? "unknown"} ·
            retiring {observed?.retiring ?? "unknown"} · unobserved reservations{" "}
            {drain?.unobserved ?? "unknown"}.
          </p>
          {drain?.blockers.map((b, i) => (
            <p key={i}>{b.action}</p>
          ))}
          <p>
            Even with new claims paused, a registered idle runner may accept a
            job. Verify every registration, original release and inventory
            before retirement. Recent receipts are a bounded window.
          </p>
          <label>
            <input
              type="checkbox"
              checked={failed}
              onChange={(e) => outage(e.target.checked)}
            />{" "}
            Simulate replacement unavailable
          </label>
          <label>
            Single-window interruption in minutes
            <input
              type="text"
              inputMode="numeric"
              value={minutes}
              onChange={(e) => duration(e.target.value)}
            />
          </label>
          {windowHours != null &&
            Number.isSafeInteger(original.budget?.runners) && (
              <p>
                Single window removes{" "}
                {(windowHours * original.budget.runners).toFixed(2)} configured
                slot-hours of supply. Staged replacement keeps the original
                until a verified cutover. Actual downtime and diverted demand
                remain unknown.
              </p>
            )}
          <p>
            Model one additional runner per checked pool, in list order. This
            tests the destination budget alone. Group, workflow, host and
            storage checks remain independent.
          </p>
          {!model.rows.length && (
            <p>
              No original route in this snapshot. Verify every retained charge
              independently.
            </p>
          )}
          {model.rows.map((r) => (
            <div key={r.id}>
              <label>
                <input
                  type="checkbox"
                  checked={r.selected}
                  onChange={(e) =>
                    stage(
                      e.target.checked
                        ? [...chosen, r.id]
                        : chosen.filter((id) => id !== r.id),
                    )
                  }
                />
                {r.repo || "Unmapped repository"} · {r.id} ·{" "}
                {r.size || "unknown size"}
              </label>
              <p>
                Pool-wide charges {r.charge ?? "unknown"} · other configured
                hosts {r.alternate.join(", ") || "none"} · preparation{" "}
                {r.preparations?.map((p) => p.state).join(", ") || "unobserved"}{" "}
                · original jobs{" "}
                {r.lanes
                  ?.map((l) => l.job_id + " (" + l.state + ")")
                  .join(", ") || "unobserved"}
              </p>
              <p>
                {failed
                  ? "Replacement unavailable. Defer cutover."
                  : !r.fit
                    ? "Fit unavailable"
                    : r.reserved
                      ? "Budget models one runner"
                      : r.fit.count
                        ? "Fits before staging"
                        : "No fit · " + r.fit.axes.join(", ")}{" "}
                ·{" "}
                {r.issues.join(" · ") ||
                  "Recheck eligibility and owner approval"}
              </p>
            </div>
          ))}
          <p>
            Remaining after modeled mix ·{" "}
            {failed ? "unavailable" : units(model.available)}.{" "}
            <a href="#scaling-limits">Refresh scaling limits</a> and{" "}
            <a href="#lifecycle">review authoritative drain blockers</a>.
          </p>
        </>
      )}
    </details>
  );
}

import { useState } from "react";
import { controls } from "./fair-use.js";
const pct = (n) => Number((n / 100).toFixed(2)) + "%";
export function FairStatus({ host }) {
  if (!host?.fair_use) return null;
  const r = host.fair_status;
  return (
    <section aria-label={"Shared CPU on " + host.id}>
      <strong>
        {!r || r.held
          ? "Admission held"
          : r.warning
            ? "Near CPU limit"
            : "CPU budget available"}
      </strong>{" "}
      · {r?.reason || "Refresh signed observations"}
      {r?.windows?.map((w) => (
        <div key={w.minutes}>
          <meter
            aria-label={w.minutes + " minute CPU allowance"}
            min="0"
            max={w.limit_bp}
            value={Math.min(w.limit_bp, w.average_bp)}
          />{" "}
          {w.minutes} min · {pct(w.average_bp)} of {pct(w.limit_bp)} ·{" "}
          {Math.abs(w.remaining_seconds / 60).toFixed(2)} host-min{" "}
          {w.remaining_seconds < 0 ? "over" : "left"}
          {w.exhaustion_seconds != null &&
            " · estimated limit in " +
              Math.ceil(w.exhaustion_seconds / 60) +
              " min"}
          {w.recovery_seconds != null &&
            " · estimated crossing in " +
              Math.ceil(w.recovery_seconds / 60) +
              " min"}
        </div>
      ))}
      <small>
        Admission only. Running jobs and other processes are not throttled.
        Estimates assume unchanged load.
        {r?.observed_ms
          ? " Sampled " + new Date(r.observed_ms).toLocaleString()
          : ""}
      </small>
    </section>
  );
}
export function FairUseFields({ selected, hosts }) {
  const [source, setSource] = useState(selected?.id),
    [off, setOff] = useState(false);
  const rule = hosts.find((h) => h.id === source)?.fair_use;
  return (
    <>
      <FairStatus host={selected} />
      <p>
        Changes affect new claims only. Missing signed history holds this server
        until every window is covered. Leave optional fields blank to disable
        them.
      </p>
      {selected?.fair_use && (
        <label style={{display:"flex", alignItems:"center", gap:"0.5rem"}}>
          <input style={{width:"auto"}}
            type="checkbox"
            name="disableFair"
            checked={off}
            onChange={(e) => setOff(e.target.checked)}
          />
          Remove admission policy
        </label>
      )}
      {!off && (
        <>
          <label>
            Start from a server policy (independent copy)
            <select value={source} onChange={(e) => setSource(e.target.value)}>
              {hosts
                .filter((h) => h.id === selected?.id || h.fair_use)
                .map((h) => (
                  <option key={h.id}>{h.id}</option>
                ))}
            </select>
          </label>
          <div className="budget-fields" key={source}>
            <label>
              Windows · minutes=percent
              <input
                required
                name="windowRules"
                placeholder="15=80, 180=50"
                defaultValue={rule?.windows
                  .map((w) => w.minutes + "=" + w.limit_bp / 100)
                  .join(", ")}
              />
            </label>
            {controls.map(([key, label, max]) => (
              <label key={key}>
                {label}
                <input
                  type="number"
                  name={key}
                  min="0"
                  max={max}
                  step={key.endsWith("_bp") ? "0.01" : "1"}
                  defaultValue={
                    rule?.[key]
                      ? rule[key] / (key.endsWith("_bp") ? 100 : 1)
                      : ""
                  }
                />
              </label>
            ))}
          </div>
        </>
      )}
    </>
  );
}
export function FairReview({ before, after }) {
  function summary(p) {
    return (
      p?.windows
        .map(
          (w) =>
            w.minutes +
            " min at " +
            pct(w.limit_bp) +
            " (" +
            Number(((w.minutes * w.limit_bp) / 10000).toFixed(3)) +
            " full-host minutes)",
        )
        .join(", ") || "Disabled"
    );
  }
  return (
    <>
      <p>Current · {summary(before)}</p>
      <p>Proposed · {summary(after)}</p>
      {controls
        .filter(([k]) => before?.[k] !== after?.[k])
        .map(([k, l]) => (
          <div key={k}>
            {l} · {before?.[k] / (k.endsWith("_bp") ? 100 : 1) || "off"} →{" "}
            {after?.[k] / (k.endsWith("_bp") ? 100 : 1) || "off"}
          </div>
        ))}
      <p>
        {after
          ? "New claims require continuous signed history. Existing jobs keep their current CPU limits."
          : "This removes the rolling admission check. Other capacity requirements remain."}
      </p>
    </>
  );
}

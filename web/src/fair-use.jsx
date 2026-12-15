import { useState } from "react";
import { controls, distribution } from "./fair-use.js";
const modes = {
  "": "Admission with saved placement",
  observe: "Observe only",
  warn: "Warn only",
  restrict: "Restrict new admissions",
  redirect: "Redirect compatible work",
  enforce: "Enforce runner quota",
};
const pct = (n) => Number((n / 100).toFixed(2)) + "%";
export function FairStatus({ host }) {
  if (!host?.fair_use) return null;
  const p = host.fair_use,
    r = host.fair_status,
    v = r?.runtime;
  const observe = ["warn", "observe"].includes(p.mode);
  return (
    <section aria-label={"Shared CPU on " + host.id}>
      <strong>
        {observe
          ? modes[p.mode]
          : !r || r.held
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
      {r?.binding_minutes>0&&<p>Binding CPU window · {r.binding_minutes} minutes</p>}
      {p.heavy_max > 0 && (
        <p>
          All routes · up to {p.heavy_max} runners requesting at least{" "}
          {p.heavy_cpu_millis} mCPU each.
        </p>
      )}
      {r?.breakdown && (
        <p>
          Executing {pct(r.breakdown.executing_bp)} (system{" "}
          {pct(r.breakdown.system_bp)}) · I/O wait {pct(r.breakdown.iowait_bp)}{" "}
          · steal {pct(r.breakdown.steal_bp)}
        </p>
      )}
      {v ? (
        <div>
          <strong>
            Runner quota readback · {v.applied_millis} / {v.ceiling_millis} mCPU
          </strong>
          {v.dir_slices?.length ? (
            <details>
              <summary>
                {v.dir_slices.length} commissioned DIR slices · includes capsule overhead
              </summary>
              <p>Verified aggregate ceiling at sample time. Check the original runner for guest limits and execution.</p>
              {!distribution(v).length && <p>Distribution unverified. Check the signed host report.</p>}
              {distribution(v).map(({pin,amount,change,used,unused}) => (
                <div key={pin.name}>
                  <strong>{pin.name} · {amount} mCPU</strong>
                  {pin.weight > 0 && <> · weight {pin.weight} · {change === 0 ? "at weighted share" :
                    Math.abs(change) + (change > 0 ? " mCPU borrowed" : " mCPU lent")}</>}
                  <p>Previous interval · {used == null ? "Usage unavailable" : used+" mCPU used · "+unused+" mCPU unused"}</p>
                  <small>Eligible pools · {pin.pools?.join(", ") || "Unknown"}</small>
                </div>
              ))}
              <small>Shares apply to the whole capsule. Pool eligibility alone cannot identify the consuming repository.</small>
            </details>
          ) : (
            <p>Service boundary only. No verified DIR guest coverage.</p>
          )}
          <p>
            Managed {v.managed_millis ?? "—"} · other accounted load{" "}
            {v.other_millis ?? "—"} mCPU · aggregate throttle counter change{" "}
            {v.throttled_us == null
              ? "—"
              : (v.throttled_us / 1e6).toFixed(2) + " s"}
          </p>
          <small>
            {v.reason} · {new Date(v.at_ms).toLocaleString()}
          </small>
        </div>
      ) : (
        <p>Runtime control unverified. No current runner boundary readback.</p>
      )}
      <small>
        {p.mode === "enforce"
          ? "Dedicated runner boundary required. Whole-host compliance is not guaranteed."
          : "This setting does not change live CPU quotas."}
        {" "}Estimates assume unchanged load.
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
      {!selected?.template && <FairStatus host={selected} />}
      <p>
        Signed history is required for admission protection. Monitoring modes
        leave CPU admission unchanged. Heavy limits apply independently. Live
        control requires a matching, separately approved host service.
      </p>
      {selected?.fair_use && (
        <label style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
          <input
            style={{ width: "auto" }}
            type="checkbox"
            name="disableFair"
            checked={off}
            onChange={(e) => setOff(e.target.checked)}
          />
          {selected?.template
            ? "Delete unused template"
            : "Remove admission policy"}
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
              CPU policy mode
              <select name="cpuMode" defaultValue={rule?.mode || ""}>
                {Object.entries(modes).map(([k, v]) => (
                  <option key={k} value={k}>
                    {v}
                  </option>
                ))}
              </select>
            </label>
            <label style={{display:"flex",gap:"0.5rem",alignItems:"center"}}>
              <input type="checkbox" name="preferDedicated" style={{width:"auto"}}
                defaultChecked={rule?.prefer_dedicated === true} /> Shared host · prefer equivalent dedicated capacity first
            </label>
            <label>
              Count CPU as
              <select
                name="cpuAccounting"
                defaultValue={rule?.accounting || ""}
              >
                <option value="">Non-idle including wait and steal</option>
                <option value="non_idle">Explicit non-idle</option>
                <option value="executing">Executing only</option>
              </select>
            </label>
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
      <p>
        {before ? modes[before.mode || ""] : "Disabled"} →{" "}
        {after ? modes[after.mode || ""] : "Disabled"} ·{" "}
        {before?.accounting || "non_idle"} → {after?.accounting || "non_idle"}
      </p>
      {after?.mode === "enforce" && (
        <details>
          <summary>Reviewed host service policy</summary>
          <p>
            Coordinate this policy with the host owner. A missing or mismatched
            readback holds admissions.
          </p>
          <pre>{JSON.stringify(after, null, 2)}</pre>
        </details>
      )}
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
          ? "This review does not authorize changing the host service. Existing charges remain."
          : "This removes the rolling admission check. Other capacity requirements remain."}
      </p>
    </>
  );
}

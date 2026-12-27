import React, { useState } from "react";
import { model, displacement } from "./history-replay.js";
import { archiveTrace, grouped } from "./observation-review.js";

const initial = {
  repo: "",
  weight: "",
  cap: "",
  priority: "",
  withdraw: "",
  add: false,
  remove: false,
  spare: false,
  cold: "0",
  ready: "0",
  resize: "",
  ceiling: "",
  strategy: "first",
  hold: "",
  offset: "0",
  delay: "0",
  cpu: "4000",
  memory: "8192",
  disk: "81920",
  slots: "4",
  cost: "",
  extra: "",
  faster: "0",
  upgrade: false,
  equal: false,
  sightings: false,
  excluded: [],
  compatible: false,
};
export function RecordedReplay({ jobs, Grid, partial }) {
  const snapshots = new Map();
  for (const j of jobs)
    for (const e of j.rows)
      if (e.decision && j.group && e.confidence !== "inferred") {
        const revision = e.decision.policy_revision;
        snapshots.set(JSON.stringify([j.group, revision]), [j.group, revision]);
      }
  for (const [revision, entries] of grouped(
    [...snapshots.values()],
    (v) => v[1],
  ))
    if (entries.length > 1)
      snapshots.set(JSON.stringify([null, revision]), [null, revision]);
  const [key, select] = useState(""),
    [f, set] = useState(initial);
  const selected = snapshots.get(key),
    multi = selected?.[0] === null;
  const sample =
    selected && archiveTrace(jobs, selected[0], selected[1], f.sightings);
  const update = (k, v) =>
    set({
      ...f,
      [k]: v,
      ...(k === "repo"
        ? {
            remove: false,
            spare: false,
            weight: "",
            priority: "",
            resize: "",
            cap: "",
            faster: "0",
          }
        : {}),
    });
  const choices = (label, k, items) => (
    <label>
      {label}
      <select value={f[k]} onChange={(e) => update(k, e.target.value)}>
        <option value="">Unchanged</option>
        {items.map((x) => (
          <option key={x}>{x}</option>
        ))}
      </select>
    </label>
  );
  const input = (label, k) => (
    <label>
      {label}
      <input
        type="number"
        min="0"
        value={f[k]}
        onChange={(e) => update(k, e.target.value)}
      />
    </label>
  );
  const flag = (label, k) => (
    <label>
      <span>
        <input
          type="checkbox"
          checked={f[k]}
          onChange={(e) => update(k, e.target.checked)}
        />{" "}
        {label}
      </span>
    </label>
  );
  function compare({ trace, names, machines }) {
    const repos = [...new Set(trace.map((j) => j.repo))],
      profiles = [...new Set(trace.map((j) => j.profile))];
    const first = trace.find((j) => j.repo === f.repo);
    const replacement = trace.find((j) => j.profile === f.resize);
    const consistent=!replacement || trace.filter(j=>j.profile===f.resize)
      .every(j=>String(j.size)===String(replacement.size));
    const slots = machines.reduce((n, m) => n + m[3], 0);
    const reference = {
      machines,
      weighted: true,
      cap: slots,
      groupCap: multi ? slots : (trace[0].ceiling ?? slots),
      cold: +f.cold,
      multiple: multi,
    };
    const proposal = trace.map((j) => ({
      ...j,
      extraRoute:f.compatible,
      weight: f.equal ? 1 : j.weight,
      ...(j.repo === f.repo
        ? {
            weight: f.weight ? +f.weight : f.equal ? 1 : j.weight,
            priority: f.priority ? +f.priority : j.priority,
            cap: f.cap ? +f.cap : j.cap,
            routes: f.remove ? [] : j.routes,
            size: replacement?.size || j.size,
            runtime: j.runtime * (1 - Number(f.faster) / 100),
          }
        : {}),
    }));
    const spare =
      f.spare && first ? { repo: first.repo, profile: first.profile } : null;
    const withdrawn = names.flatMap((name, i) =>
      name === f.withdraw || f.excluded.includes(name) ? [i] : [],
    );
    const addition = [+f.cpu, +f.memory * 1048576, +f.disk * 1048576, +f.slots];
    const hold =
      spare && +f.hold
        ? {
            start: trace[0].at + Number(f.offset) * 1000,
            end: trace[0].at + (Number(f.offset) + Number(f.hold)) * 1000,
          }
        : null;
    const allowed =
      (!f.repo || first) &&
      (!f.resize || (replacement && consistent)) &&
      +f.delay<=31536000 && +f.hold<=31536000 && +f.offset<=31536000 &&
      (!spare ||
        (first.routes.includes(0) &&
          !f.remove &&
          !withdrawn.includes(0) &&
          first.cap !== 0 &&
          f.cap !== "0")) &&
      [
        "weight",
        "priority",
        "cap",
        "ceiling",
        "cold",
        "ready",
        "offset",
        "hold",
        "delay",
        "faster",
      ].every((k) => Number.isSafeInteger(+f[k]) && +f[k] >= 0) &&
      +f.faster < 100 &&
      (!f.weight || +f.weight > 0) &&
      (!(f.add || f.upgrade) ||
        addition.every((n) => Number.isSafeInteger(n) && n > 0));
    const results = [
      model(trace, machines[0], reference),
      allowed &&
        model(proposal, machines[0], {
          ...reference,
          groupCap: f.ceiling ? +f.ceiling : reference.groupCap,
          strategy: f.strategy,
          machines: f.upgrade ? [addition, ...machines.slice(1)] : machines,
          clone: f.add,
          addition,
          delay: +f.delay,
          withdrawn,
          standby: spare,
          windowHold: hold,
          ready: +f.ready,
        }),
    ];
    const [base, change] = results;
    const delta = base && change && displacement(base,change);
    const changes=delta?.changed || [];
    const host = (i) =>
      i == null ? "Unserved" : (names[i] ?? "Proposed host");
    const validPrice = (v) => /^\d{1,8}(\.\d{1,2})?$/.test(v);
    return (
      <>
        <p>
          {trace.length} completed jobs of {jobs.length} loaded ·{" "}
          {names.join(", ")} · shared limit {reference.groupCap}{" "}
          {multi || trace[0].ceiling == null ? "(assumed total slots)" : ""}.
        </p>
        {trace.some((j) => j.lowerBound) && (
          <p role="status">
            {trace.filter((j) => j.lowerBound).length} arrivals use first
            sighting. Earlier waiting and rank are unknown.
          </p>
        )}
        {(partial ||
          trace.length !== jobs.length ||
          trace.some((j) => j.lowerBound)) && (
          <p role="status">
            Incomplete demand. Comparisons are inconclusive outside these recorded routes.
            Defer purchase decisions.
          </p>
        )}
        <label>
          Placement strategy
          <select
            value={f.strategy}
            onChange={(e) => update("strategy", e.target.value)}
          >
            <option value="first">First compatible host</option>
            <option value="best">Best fit</option>
            <option value="preserve">Preserve scarce hosts</option>
          </select>
        </label>
        {choices("Change repository", "repo", repos)}
        {choices("Exclude server", "withdraw", names)}
        <details>
          <summary>Site loss and recovery order</summary>
          <p>
            Select all servers at the unavailable site. Their assignments remain
            with the original writer. Restore a route in this estimate only
            after reconciling inventory, current eligibility and retained
            charges.
          </p>
          {names.map((name) => (
            <label key={name}>
              <span>
                <input
                  type="checkbox"
                  checked={f.excluded.includes(name)}
                  onChange={(e) =>
                    update(
                      "excluded",
                      e.target.checked
                        ? [...f.excluded, name]
                        : f.excluded.filter((v) => v !== name),
                    )
                  }
                />{" "}
                Exclude {name} with site
              </span>
            </label>
          ))}
          <p>
            {
              trace.filter((j) => j.routes.every((h) => withdrawn.includes(h)))
                .length
            }{" "}
            original jobs lose all recorded routes before any hypothetical
            purchase. A machine added to this model is assumed to be at an
            available site.
          </p>
        </details>
        {input("Shared maximum", "ceiling")}
        {input("Cold seconds", "cold")}
        {flag("Equal weights", "equal")}
        <div>
          {flag("Add hypothetical server alongside " + names[0], "add")}
          {flag("Replace budget on " + names[0], "upgrade")}
        </div>
        {(f.add || f.upgrade) && (
          <>
            <p>
              Hypothetical hardware after reserves. A new host has no routes unless you explicitly assume matching
              routes after commissioning. It adds no
              current capacity.
            </p>
            {f.add && flag("Assume separately commissioned routes matching "+names[0],"compatible")}
            {input("Available mCPU", "cpu")}
            {input("Available RAM MiB", "memory")}
            {input("Available storage MiB", "disk")}
            {input("Slots", "slots")}
            {f.add && input("Commissioning delay seconds", "delay")}
          </>
        )}
        {first && (
          <div>
            {input("Repository weight", "weight")}
            {input("Repository priority", "priority")}
            {input("Repository maximum", "cap")}
            {choices("Assume compatible size", "resize", profiles)}
            {input("Execution reduction %", "faster")}
            {flag("Remove from selected groups", "remove")}
            {flag("Reserve one slot on " + names[0], "spare")}
            {spare && (
              <>
                <p>
                  Empty duration models a continuously prepared machine. A timed
                  reservation holds capacity only and includes cold startup. No
                  registered idle behavior is assumed.
                </p>
                {input("Reservation offset seconds", "offset")}
                {input("Reservation length seconds", "hold")}
                {!+f.hold && input("Prepared seconds", "ready")}
              </>
            )}
          </div>
        )}
        {input("Monthly fleet cost", "cost")}
        {input("Monthly added cost", "extra")}
        <p>
          Use a single local currency and one representative month. Cost ratios
          assume the loaded work represents that month. No extrapolation.
        </p>
        {results.map((r, i) => {
          if (!r)
            return (
              <p key={i}>
                Check limits, weights, unique replacement size, eligible spare, hardware and times within one year. At most 128
                completed jobs.
              </p>
            );
          const success = r.placements.filter(
            (x) => x.start != null && x.result === "success",
          );
          const hours = success.reduce((n, j) => n + j.runtime / 36e5, 0);
          const price =
            validPrice(f.cost) &&
            (!i || !(f.add || f.upgrade) || validPrice(f.extra))
              ? +f.cost + (i && (f.add || f.upgrade) ? +f.extra : 0)
              : null;
          return (
            <section key={i}>
              <h4>{i ? "Proposed model" : "Reference model"}</h4>
              <p>
                {r.completed} served · {r.unserved} unserved · {r.warm}{" "}
                {hold ? "reserved" : "prepared"} starts · {r.unused}s unused
                reserve · {Math.round(r.freeSeconds)} slot seconds outside
                execution · utilization{" "}
                {r.utilization == null
                  ? "—"
                  : (100 * r.utilization).toFixed(1) + "%"}
              </p>
              <p>Free resource seconds after commitments (mCPU / RAM MiB / disk MiB / slots) ·
                {r.idleResources.map((n,k)=>Math.round(n/(k===1||k===2?1048576:1))).join(" / ")}</p>
              {price != null && (
                <p>
                  Monthly {price.toFixed(2)} · per success{" "}
                  {success.length ? (price / success.length).toFixed(2) : "—"} ·
                  per useful hour {hours ? (price / hours).toFixed(2) : "—"}
                </p>
              )}
              <Grid
                head={[
                  "Repository or group",
                  "Served",
                  "P50 s",
                  "P95 s",
                  "Longest s",
                  "Unserved",
                ]}
                rows={[...r.byRepo, ...(multi ? r.byGroup : [])].map((x) => [
                  x.repo,
                  x.count,
                  x.median ?? "—",
                  x.tail ?? "—",
                  x.worst ?? "—",
                  x.unserved,
                ])}
              />
            </section>
          );
        })}
        {base && change && (
          <>
            {Number.isFinite(delta.first) && <p>First changed placement at {new Date(delta.first).toISOString()}.</p>}
            <h4>Changed placements · {changes.length}</h4>
            <Grid
              head={[
                "Arrival / job",
                "Before → proposal",
                "Wait change s",
                "Constraints encountered",
              ]}
              rows={change.placements
                .filter((r) => changes.includes(r) || r.start == null)
                .map((r) => {
                  const b = base.placements[r.index];
                  return [
                    r.repo + " #" + r.job,
                    host(b.host) + " → " + host(r.host),
                    b.wait == null || r.wait == null ? "—" : r.wait - b.wait,
                    delta.explain(r),
                  ];
                })}
            />
            <p>
              Ordered by original arrival. Unserved work has no predicted wait.
              A change can move a later job indirectly through an earlier
              placement.
            </p>
          </>
        )}
      </>
    );
  }
  return (
    <details id="route-model">
      <summary>Replay recorded routes</summary>
      <p>
        Simulation only. First compatible placement is the reference. Stable
        eligible budgets and observed durations are required. Outside charges
        and unknown arrivals are excluded. Occupied slots divided by weight
        break priority ties. Aging takes precedence after 30 minutes.
      </p>
      <label>
        Group and policy
        <select
          value={key}
          onChange={(e) => {
            select(e.target.value);
            set(initial);
          }}
        >
          <option value="">Select recorded policy</option>
          {[...snapshots].map(([k, [group, revision]]) => (
            <option key={k} value={k}>
              {group ?? "All groups"} · {revision}
            </option>
          ))}
        </select>
      </label>
      {flag("Include observed queue lower bounds", "sightings")}
      {sample?.trace.length ? (
        compare(sample)
      ) : (
        <p>
          Requires matching queue, execution, reservation, profile and stable
          eligible budgets before execution.
        </p>
      )}
    </details>
  );
}

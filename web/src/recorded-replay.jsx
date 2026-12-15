import React, { useState } from "react";
import { model } from "./history-replay.js";
import { archiveTrace } from "./observation-review.js";

export function RecordedReplay({ jobs }) {
  const snapshots = new Map();
  for (const j of jobs)
    for (const e of j.rows)
      if (e.decision && j.group)
        snapshots.set(JSON.stringify([j.group, e.decision.policy_revision]), [
          j.group,
          e.decision.policy_revision,
        ]);
  const [key, select] = useState("");
  const [fields, set] = useState({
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
  });
  const selected = snapshots.get(key);
  const sample = selected && archiveTrace(jobs, selected[0], selected[1]);
  const choices = (label, k, items) => (
    <label>
      {label}
      <select
        value={fields[k]}
        onChange={(e) => set({ ...fields, [k]: e.target.value })}
      >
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
        value={fields[k]}
        onChange={(e) => set({ ...fields, [k]: e.target.value })}
      />
    </label>
  );
  const flag = (label, k) => (
    <label>
      <span>
        <input
          type="checkbox"
          checked={fields[k]}
          onChange={(e) => set({ ...fields, [k]: e.target.checked })}
        />{" "}
        {label}
      </span>
    </label>
  );
  function compare({ trace, names, machines }) {
    const repos = [...new Set(trace.map((j) => j.repo))],
      profiles = [...new Set(trace.map((j) => j.profile))];
    const first = trace.find((j) => j.repo === fields.repo);
    const replacement = trace.find((j) => j.profile === fields.resize);
    const slots = machines.reduce((n, m) => n + m[3], 0);
    const reference = {
      machines,
      weighted: true,
      cap: slots,
      groupCap: trace[0].ceiling ?? slots,
      cold: +fields.cold,
    };
    const proposal = trace.map((j) =>
      j.repo !== fields.repo
        ? j
        : {
            ...j,
            weight: fields.weight ? +fields.weight : j.weight,
            priority: fields.priority ? +fields.priority : j.priority,
            cap: fields.cap ? +fields.cap : j.cap,
            routes: fields.remove ? [] : j.routes,
            size: replacement?.size || j.size,
          },
    );
    const spare =
      fields.spare && first
        ? { repo: first.repo, profile: first.profile }
        : null;
    const allowed =
      (!fields.repo || first) &&
      (!fields.resize || replacement) &&
      (!spare ||
        (first.routes.includes(0) &&
          !fields.remove &&
          fields.withdraw !== names[0] &&
          first.cap !== 0 &&
          fields.cap !== "0")) &&
      ["weight", "priority", "cap", "ceiling", "cold", "ready"].every(
        (k) => Number.isSafeInteger(+fields[k]) && +fields[k] >= 0,
      );
    const results = [
      model(trace, machines[0], reference),
      allowed &&
        model(proposal, machines[0], {
          ...reference,
          groupCap: fields.ceiling ? +fields.ceiling : reference.groupCap,
          clone: fields.add,
          withdrawn: [names.indexOf(fields.withdraw)],
          standby: spare,
          ready: +fields.ready,
        }),
    ];
    return (
      <>
        <p>
          {trace.length} completed jobs of {jobs.length} loaded ·{" "}
          {names.join(", ")} · shared limit {reference.groupCap}
          {trace[0].ceiling == null ? " (assumed total slots)" : ""}.
        </p>
        {choices("Change repository", "repo", repos)}
        {choices("Exclude server", "withdraw", names)}
        {input("Shared maximum", "ceiling")}
        {input("Cold seconds", "cold")}
        {flag("Add compatible copy of " + names[0], "add")}
        {first && (
          <div>
            {input("Repository weight", "weight")}
            {input("Repository priority", "priority")}
            {input("Repository maximum", "cap")}
            {choices("Assume compatible size", "resize", profiles)}
            {flag("Remove from this group", "remove")}
            {flag(
              "Reserve one unregistered prepared slot on " + names[0],
              "spare",
            )}
            {fields.spare && input("Prepared seconds", "ready")}
          </div>
        )}
        {results.map((r, i) => (
          <section key={i}>
            <h4>{i ? "Proposed model" : "Reference model"}</h4>
            {r ? (
              <>
                <p>
                  {r.completed} served · {r.unserved} unserved · {r.warm}{" "}
                  prepared starts · execution slot utilization{" "}
                  {r.utilization == null ? "—" : (100 * r.utilization).toFixed(1) + "%"}
                  {" "}· constraints {r.blocks.join(", ") || "none"}
                </p>
                {r.byRepo.map((x) => (
                  <p key={x.repo}>
                    {x.repo} · {x.count} served · P95 wait {x.tail ?? "—"} s ·{" "}
                    {x.unserved} unserved
                  </p>
                ))}
              </>
            ) : (
              <p>
                Check the selected route, nonnegative whole limits and
                preparation fit.
              </p>
            )}
          </section>
        ))}
      </>
    );
  }
  return (
    <details>
      <summary>Replay recorded routes</summary>
      <p>
        Model up to 128 completed jobs within one original group and policy.
        Only recorded eligible destinations enter the model. Excludes outside
        charges, unobserved arrivals and changing host budgets. Starts empty
        with fixed runtimes. Equal priority uses occupied slots divided by
        weight, then arrival. Aging takes precedence after 30 minutes. This
        approximation cannot predict a live grant.
      </p>
      <label>
        Group and policy
        <select
          value={key}
          onChange={(e) => {
            select(e.target.value);
            set({
              ...fields,
              repo: "",
              resize: "",
              withdraw: "",
              spare: false,
              remove: false,
            });
          }}
        >
          <option value="">Select recorded policy</option>
          {[...snapshots].map(([k, x]) => (
            <option key={k} value={k}>
              {x.join(" · ")}
            </option>
          ))}
        </select>
      </label>
      {sample?.trace.length ? (
        compare(sample)
      ) : (
        <p>
          Requires matching queue, execution, reservation, profile and stable
          eligible host budgets recorded before execution.
        </p>
      )}
    </details>
  );
}

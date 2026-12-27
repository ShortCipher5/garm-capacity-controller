import React, { useState } from "react";
import { PrivatePlan } from "./private-plan.jsx";
import {
  workflowReview,
  groupMembers,
  groupProposal,
  policyHealth,
  topology,
} from "./broker-policy-assistance.js";
import { validateBrokerPolicy } from "./broker-policy-client.js";

const fields = [
  ["priority", "Priority"],
  ["weight", "Weight"],
  ["cap", "Repository maximum"],
  ["pool", "Pool maximum"],
  ["idle", "Stock idle"],
];
const empty = {
  priority: "",
  weight: "",
  cap: "",
  pool: "",
  idle: "",
  profile: "",
};
const describe = (r) =>
  "priority " +
  (r.priority ?? 0) +
  " · weight " +
  r.weight +
  " · cap " +
  r.max_runners;
export function GroupDefaults({ view, onApply }) {
  const [id, choose] = useState(""),
    [values, edit] = useState(empty),
    [selected, pick] = useState([]);
  const members = groupMembers(view.policy, id);
  const profiles = [...new Set(Object.values(view.pool_sizes || {}))];
  let proposal, message;
  try {
    proposal = groupProposal(view, id, values, selected);
  } catch (error) {
    message = error.message;
  }
  return (
    <details>
      <summary>Review group defaults and exceptions</summary>
      <p>
        Only checked members inherit the entered fields. Blank values retain
        current edits. Pool filters use the recorded profile. Profile binding
        and workflow approval stay separate.
      </p>
      <label>
        Template group
        <select
          value={id}
          onChange={(e) => {
            choose(e.target.value);
            pick([]);
          }}
        >
          <option value="">Choose a group</option>
          {(view.policy.groups || []).map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
      </label>
      <div className="daily-controls">
        {fields.map(([k, label]) => (
          <label key={k}>
            Default {label}
            <input
              type="text"
              inputMode="numeric"
              value={values[k]}
              onChange={(e) => edit({ ...values, [k]: e.target.value })}
            />
          </label>
        ))}
        <label>
          Pool settings for
          <select
            value={values.profile}
            onChange={(e) => edit({ ...values, profile: e.target.value })}
          >
            <option value="">All member sizes</option>
            {profiles.map((p) => (
              <option key={p}>{p}</option>
            ))}
          </select>
        </label>
      </div>
      {members.map(({ r, pools, split }) => {
        const checked = selected.includes(r.id);
        const after = proposal?.changes.find(
          (x) => x.before.id === r.id,
        )?.after;
        return (
          <div key={r.id}>
            <label>
              <input
                type="checkbox"
                checked={checked}
                onChange={() =>
                  pick(
                    checked
                      ? selected.filter((v) => v !== r.id)
                      : [...selected, r.id],
                  )
                }
              />
              Inherit defaults for {r.id}
            </label>
            <p>
              {!checked
                ? "Local exception"
                : after
                  ? "Proposed change"
                  : "No previewed difference"}{" "}
              · {describe(r)}
              {after ? " → " + describe(after) : ""}
              {split ? " · also used outside this group" : ""}
            </p>
            {pools.map((p) => {
              const next = after?.pools.find((x) => x.id === p.id) || p;
              return (
                <p key={p.id}>
                  {p.id} · {view.pool_sizes?.[p.id] || "size unverified"} · cap{" "}
                  {p.max_runners} → {next.max_runners} ·{" "}
                  {view.workflow_bound_pools?.includes(p.id)
                    ? "workflow bound, idle unavailable"
                    : "stock idle " + p.warm_idle + " → " + next.warm_idle}{" "}
                  · prepared minimum {p.min_prepared ?? 0} unchanged
                </p>
              );
            })}
          </div>
        );
      })}
      {message && <p role="status">{message}</p>}
      <button
        type="button"
        disabled={!proposal?.changes.length}
        onClick={() => onApply(proposal.draft)}
      >
        Copy defaults into draft
      </button>
      <p>
        Compare queue order below before saving. Changes to future admission
        leave original assignments charged.
      </p>
      <PrivatePlan
        kind="group defaults"
        selection={
          id ? [{ id, values, selected, revision:view.policy.revision, scope: topology(view.policy) }] : []
        }
        onResume={async ([item]) => {
          validateBrokerPolicy(view.policy);
          if (
            !item ||
            item.id !== id || item.revision !== view.policy.revision ||
            JSON.stringify(item.scope) !== JSON.stringify(topology(view.policy))
          )
            return "Select the original group and verify unchanged revision and membership. Rebuild changed scopes.";
          if (
            Object.keys(empty).some(
              (k) => typeof item.values?.[k] !== "string",
            ) ||
            (item.values.profile && !profiles.includes(item.values.profile)) ||
            !Array.isArray(item.selected)
          )
            throw Error();
          groupProposal(view, id, item.values, item.selected);
          edit(item.values);
          pick(item.selected);
          return "Defaults and exceptions restored for review. No policy fields changed.";
        }}
      />
    </details>
  );
}
export function PolicyHealth({ view, scenario, plan }) {
  const rows = policyHealth(view, scenario, plan);
  return (
    <details>
      <summary>Configuration health and repository changes</summary>
      <p>
        Review the current draft against the last recorded mappings and charges.
        Recent waits include earlier decisions and cannot prove inactivity.
        Confirm workflow ownership and current demand before withdrawing any
        route.
      </p>
      {plan
        .filter((x) => !rows.some((r) => r.id === x.registration))
        .map((x) => (
          <p key={x.id}>
            {x.owner}/{x.name} ·{" "}
            {x.registration
              ? "Policy owner · link the registered pools"
              : "GARM administrator · verify native registration"}
          </p>
        ))}
      {rows.map((r) => (
        <section key={r.id}>
          <h4>{r.label}</h4>
          <p>
            Groups {r.names.join(", ") || "unassigned"} · charged{" "}
            {r.charged ?? "unknown"} · workflows in recent waits{" "}
            {r.workflows.join(", ") || "unobserved"} · job IDs{" "}
            {r.jobs.join(", ") || "unobserved"}
          </p>
          <p>
            {r.findings.join(" · ") ||
              "No conflict in these checks. Verify workflow approvals and actual first assignment separately."}
          </p>
        </section>
      ))}
      {(view.policy.groups || [])
        .filter((g) => !g.repositories.length && !g.pools.length)
        .map((g) => (
          <p key={g.id}>
            {g.name} · empty membership. Confirm planned use with the policy
            owner.
          </p>
        ))}
      <p>
        For App removal or transfer, preserve the original UUID and charges.
        Check pending jobs, pause new claims and reconcile registered idle
        runners before <a href="#garm-management">reviewing withdrawal</a>. A
        new owner needs fresh access and native verification.
      </p>
    </details>
  );
}

export function MembershipReview({view,scenario}){
  const [id,choose]=useState(""),[inputs,edit]=useState("");
  const repo=view.policy.repositories.find(r=>r.pools.some(p=>p.id===id));
  let report,error;
  if(repo&&inputs.trim())try{report=workflowReview(view,scenario,repo.id,id,inputs);}catch(e){error=e.message;}
  return <details>
    <summary>Workflow membership and spare capacity review</summary>
    <p>Use the current independently reviewed workflow list. This private worksheet compares a bounded sample. It cannot certify retirement, change the allowlist or release charges.</p>
    <label>Registered pool<select value={id} onChange={e=>{choose(e.target.value);edit("");}}>
      <option value="">Select a pool</option>
      {view.policy.repositories.flatMap(r=>r.pools.map(p=><option key={p.id} value={p.id}>{r.id} / {p.id}</option>))}
    </select></label>
    <label>GitHub repository ID, workflow ID, owner and status per line
      <textarea disabled={!repo} value={inputs} maxLength={32000} placeholder={"101 201 team-a review\n101 202 team-b seasonal\n101 203 team-c retired"} onChange={e=>edit(e.target.value)}/>
    </label>
    {error&&<p role="alert">{error}</p>}
    {report&&<>
      <p>Groups {report.groups.join(", ")} · also affects {report.siblings.join(", ")||"no other mapped repositories"}</p>
      <p>Pool ceiling {report.limit} · stock idle target {report.idle} · prepared minimum {report.prepared} · charged including unresolved originals {report.charged??"unknown"}. Verify actual idle registrations and retained work separately.</p>
      {report.rows.map(r=><p key={r.workflow}>{r.owner} · workflow {r.workflow} · {r.status} · matched jobs {r.observed} · queued or running for this workflow {r.active??"unknown"} · {r.proposal}</p>)}
      <p>Review the original limits above before any separate change. A pool pause can affect other workflows. Keep every assignment until the writer verifies release.</p>
    </>}
  </details>;
}

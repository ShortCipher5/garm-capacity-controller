import { validateBrokerPolicy } from "./broker-policy-client.js";

// Preserve unknown fields in comparisons. A changed or missing field must
// never turn a lost response into a receipt.
function stable(value) {
  if (Array.isArray(value)) return value.map(stable);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.keys(value)
      .sort()
      .map((k) => [k, stable(value[k])]),
  );
}
const equals = (a, b) =>
  JSON.stringify(stable(a)) === JSON.stringify(stable(b));
export function policyReadback(base, draft, current) {
  for (const p of [base, draft, current]) validateBrokerPolicy(p);
  if (draft.revision !== base.revision || current.revision < base.revision)
    throw Error(
      "Policy history changed. Check the site, writer generation and revision.",
    );
  if (equals(current, base)) return "unchanged";
  if (
    equals({ ...draft, revision: current.revision }, current) &&
    current.revision === base.revision + 1
  )
    return "matches";
  return "changed";
}
export function topology(policy) {
  return {
    repos: policy.repositories.map((r) => [r.id, r.pools.map((p) => p.id)]),
    groups: (policy.groups || []).map((g) => [
      g.id,
      g.parent_id,
      g.hosts,
      g.repositories,
      g.pools,
    ]),
  };
}
export function canRestore(base, draft, live) {
  return (
    policyReadback(base, draft, live) === "unchanged" &&
    equals(topology(base), topology(draft))
  );
}
export function groupMembers(policy, id) {
  const group = policy.groups?.find((g) => g.id === id);
  if (!group) return [];
  return policy.repositories.flatMap((r) => {
    const whole = group.repositories.includes(r.id);
    const pools = r.pools.filter((p) => whole || group.pools.includes(p.id));
    return whole || pools.length
      ? [{ r, pools, split: pools.length !== r.pools.length }]
      : [];
  });
}
export function groupProposal(view, id, defaults, selected) {
  const policy = validateBrokerPolicy(view.policy);
  const members = groupMembers(policy, id);
  if (
    !members.length ||
    !selected.length ||
    new Set(selected).size !== selected.length ||
    !selected.every((key) => members.some((m) => m.r.id === key))
  )
    throw Error("Choose current group members for the preview.");
  const proposals = new Map();
  const changes = [];
  const set = (origin, key, input) => {
    if (input === "") return;
    if (typeof input !== "string" || !/^\d+$/.test(input))
      throw Error("Enter nonnegative whole numbers.");
    origin[key] = Number(input);
  };
  for (const { r, pools, split } of members) {
    if (!selected.includes(r.id)) continue;
    if (
      split &&
      [defaults.priority, defaults.weight, defaults.cap].some((v) => v !== "")
    )
      throw Error(
        "Repository settings also affect other groups. Keep these fields blank or review this repository separately.",
      );
    const next = structuredClone(r);
    set(next, "priority", defaults.priority);
    set(next, "weight", defaults.weight);
    set(next, "max_runners", defaults.cap);
    for (const p of next.pools) {
      if (
        !pools.some((v) => v.id === p.id) ||
        (defaults.profile && view.pool_sizes?.[p.id] !== defaults.profile)
      )
        continue;
      set(p, "max_runners", defaults.pool);
      if (!view.workflow_bound_pools?.includes(p.id))
        set(p, "warm_idle", defaults.idle);
      if ((p.min_prepared ?? 0) > 0 && p.warm_idle > 0)
        throw Error(
          "A prepared slot cannot also request registered idle capacity.",
        );
    }
    if (!equals(next, r)) changes.push({ before: r, after: next });
    proposals.set(r.id, next);
  }
  const draft = {
    ...policy,
    repositories: policy.repositories.map((r) => proposals.get(r.id) || r),
  };
  validateBrokerPolicy(draft);
  return { draft, changes };
}
export function repositoryTransitions(previous, current) {
  return previous.map((old) => {
    const row = current.find((r) => r.id === old.id);
    const nameTaken = current.some(
      (r) => r.id !== old.id && r.owner === old.owner && r.name === old.name,
    );
    const state = !row
      ? nameTaken
        ? "name reused"
        : "access unavailable"
      : row.owner_id !== old.owner_id
        ? "ownership changed"
        : row.owner !== old.owner || row.name !== old.name
          ? "renamed"
          : "unchanged";
    return { id: old.id, state, linked: !!old.registration };
  });
}
export function policyHealth(view, scenario, plan) {
  const policy = view.policy;
  const groups = policy.groups || [];
  const inventory =
    scenario?.scaling?.broker_policy_revision === policy.revision
      ? scenario.scaling
      : null;
  return policy.repositories.map((r) => {
    const findings = new Set(),
      names = new Set(),
      workflows = new Set(),
      jobs = new Set();
    const selected = plan.find((x) => x.registration === r.id);
    if (!r.pools.length)
      findings.add("Registration operator · link a disabled pool");
    if (!r.max_runners) findings.add("Policy owner · repository paused");
    let charged = 0;
    const mapped = inventory?.repositories?.find(
      (x) => x.repository_id === r.id,
    );
    for (const p of r.pools) {
      const status = view.status?.pools.find(
        (row) => row.pool === p.id && row.repository === r.id,
      );
      if (!status?.charged || charged == null) charged = null;
      else charged += status.charged.runners;
      if (status?.mapping !== "recorded")
        findings.add("Registration operator · verify pool mapping");
      if (status?.charged?.runners > p.max_runners)
        findings.add("Capacity operator · retained charges exceed draft cap");
      const related = groups.filter(
        (g) => g.repositories.includes(r.id) || g.pools.includes(p.id),
      );
      if (!related.length) findings.add("Policy owner · review ungrouped pool");
      const profile = view.pool_sizes?.[p.id];
      const live = mapped?.pools?.find((row) => row.pool_id === p.id);
      if (!live) findings.add("Fleet reader · load matching scaling limits");
      else if (
        live.upstream_state !== "observed" ||
        !live.upstream_garm?.enabled
      )
        findings.add("Registration operator · check stock pool");
      if (!profile && !live?.size_profile)
        findings.add("Profile owner · verify size mapping");
      if (
        (p.min_prepared || p.warm_idle) &&
        (!p.max_runners || !r.max_runners || live?.placement_hold)
      )
        findings.add("Capacity operator · review inactive spare commitment");
      for (const g of related) {
        names.add(g.name);
        const size = profile || live?.size_profile;
        if (
          !g.hosts.length ||
          !g.limit.runners ||
          !g.limit.cpu_millis ||
          !g.limit.ram_mib ||
          g.profile_limits?.[size] === 0
        )
          findings.add("Policy owner · group or profile blocks growth");
        if (
          view.eligible_hosts &&
          !g.hosts.some((h) => view.eligible_hosts.includes(h))
        )
          findings.add("Host operator · no eligible group server");
      }
      for (const job of scenario?.data?.fleet_summary?.recent_waits || []) {
        if (job.pool !== p.id) continue;
        if (job.workflow_id) workflows.add(job.workflow_id);
        if (job.job_id) jobs.add(job.job_id);
      }
    }
    if (charged != null && charged > r.max_runners)
      findings.add("Capacity operator · repository below retained charges");
    return {
      id: r.id,
      label: selected ? selected.owner + "/" + selected.name : r.id,
      names: [...names],
      charged: r.pools.length ? charged : null,
      findings: [...findings],
      workflows: [...workflows],
      jobs: [...jobs],
    };
  });
}

// Compare an owner-supplied workflow selection with current group membership.
// Recent decisions are bounded observations, never a retirement signal.
export function workflowReview(view,scenario,repo,pool,inputs){
  const groups=(view.policy.groups||[]).filter(g=>g.repositories.includes(repo)||g.pools.includes(pool));
  const siblings=view.policy.repositories.filter(r=>r.id!==repo&&groups.some(g=>
    g.repositories.includes(r.id)||r.pools.some(p=>g.pools.includes(p.id)))).map(r=>r.id);
  const summary=scenario?.data?.fleet_summary;
  const waits=summary?.recent_waits, lanes=summary?.recent_lanes;
  const mapping=view.status?.pools?.find(p=>p.repository===repo&&p.pool===pool);
  const original=view.policy.repositories.find(r=>r.id===repo)?.pools.find(p=>p.id===pool);
  if(!original||!groups.length)throw Error("Choose a grouped pool.");
  const rows=[], seen=new Set();
  for(const line of inputs.trim().split(/\r?\n/)){
    const [id,workflow,owner,state,...rest]=line.trim().split(/\s+/);
    if(![id,workflow].every(v=>/^[1-9][0-9]{0,18}$/.test(v))||!owner||
        !["review","seasonal","retired"].includes(state)||rest.length||seen.has(workflow))
      throw Error("Enter one distinct workflow per line with repository ID, workflow ID, owner and review, seasonal or retired.");
    if(rows.length&&rows[0].id!==id)throw Error("Review only one numeric repository identity at a time.");
    seen.add(workflow);
    const matches=r=>r.repository_id===id&&r.workflow_id===workflow&&r.pool===pool;
    const jobs=new Set([...(waits||[]),...(lanes||[])].filter(matches).map(r=>r.job_id));
    const live=scenario?.activity?.rows?.filter(j=>j.repo===id&&j.workflow===workflow);
    const used=jobs.size||live?.length;
    const unknown=!waits||!lanes||!live||mapping?.mapping!=="recorded"||
      ![...waits,...lanes].some(r=>r.pool===pool&&r.repository_id===id)||
      lanes.some(r=>r.pool===pool&&r.repository_id!==id);
    const status=used?"Observed work · retain and reconcile":
      unknown?"Coverage or mapping incomplete · verify original":
      state==="seasonal"?"Seasonal · retain through next peak":
      state==="retired"?"Owner reports retirement · independently verify":
      "No match in bounded sample · check with owner";
    const held=mapping?.charged?.runners;
    const propose=!unknown&&!used&&state==="retired"&&held===0;
    rows.push({id,workflow,owner,state,status,observed:jobs.size,active:live?.length,
      proposal:propose?"Review a temporary pause with all affected owners. Preserve the original mapping and limits for restoration.":"Retain current settings"});
  }
  return {rows,groups:groups.map(g=>g.name),siblings,charged:mapping?.charged?.runners,
    idle:original.warm_idle,prepared:original.min_prepared??0,limit:original.max_runners};
}

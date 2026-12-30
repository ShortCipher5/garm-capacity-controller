import React, { useEffect, useRef, useState } from "react";
import {
  detachFleetScope,
  enrollFleetScope,
  previewFleetScopeDetachment,
  previewFleetScopeEnrollment,
  reloadFleetEnrollments,
} from "./fleet-policy-client.js";
import { eligibleMappingSizes } from "./broker-profiles-client.js";
import { newFleetOperationID, pendingPolicyRequest, PolicyReceipt, rememberPolicyRequest } from "./policy-receipt.jsx";

const enrollScope = "fleet-enroll-scope";
const detachScope = "fleet-detach-scope";
const budgetFields = [
  ["cpu_millis", "CPU millicores"],
  ["ram_mib", "RAM MiB"],
  ["disk_mib", "Disk MiB"],
  ["runners", "Runner slots"],
];

function readBudget(form, prefix) {
  const out = {};
  for (const [key] of budgetFields) {
    const value = Number(new FormData(form).get(`${prefix}_${key}`));
    if (!Number.isSafeInteger(value) || value < 1) throw new Error("Enter positive whole-number CPU, RAM, disk and runner budgets.");
    out[key] = value;
  }
  return out;
}

function BudgetInputs({ prefix, label, defaults }) {
  return <fieldset><legend>{label}</legend>
    {budgetFields.map(([key, name]) => <label key={key}>{name}
      <input type="number" name={`${prefix}_${key}`} min="1" step="1" required defaultValue={defaults?.[key] ?? ""} />
    </label>)}
  </fieldset>;
}

function ImpactSummary({ preview }) {
  const impact = preview.impact;
  const detach = preview.action === "detach";
  return <dl aria-label="Scope change impact">
    <dt>Host</dt><dd><code>{preview.host}</code>{detach
      ? impact.host_removed ? " (removed from active fleet; enrollment and monitor revoked)" : " (retained; still serves other pools)"
      : impact.new_host ? " (newly enrolled, starts paused)" : " (already enrolled)"}</dd>
    <dt>Repository</dt><dd><code>{preview.repository_id}</code>{detach
      ? impact.repository_removed ? " (unlinked from controller policy; last pool removed)" : " (retained; other pools remain)"
      : impact.new_repository ? " (newly linked, cap 0 until enabled)" : " (existing repository, new pool starts at cap 0)"}</dd>
    {!impact.new_repository && !impact.repository_removed && <><dt>Paused repositories</dt>
      <dd>Changing pools clears saved resume limits. If paused, review and set new limits in repository policy before resuming.</dd></>}
    <dt>Pool</dt><dd><code>{preview.pool_id}</code>{detach ? " (detached from placement)" : ""}</dd>
    {!detach && <><dt>Group limits</dt><dd>{impact.group_limits.cpu_millis}m CPU · {impact.group_limits.ram_mib} MiB RAM · {impact.group_limits.disk_mib || "unbounded"} MiB disk · {impact.group_limits.runners} runner(s)</dd></>}
    <dt>Shared server group</dt><dd><code>{preview.group_id}</code>{impact.new_group ? " (new)" : ""}</dd>
    {detach && <><dt>Charged runners on this pool</dt><dd>{impact.charged_runners}</dd></>}
    <dt>Writer generation / policy revision</dt><dd>{impact.generation} / {impact.policy_revision}</dd>
  </dl>;
}

export function FleetScopeEnrollment({ generation, scopes, readMappings, readProfiles, readPolicy, onChanged }) {
  const [catalog, setCatalog] = useState(null);
  const [sizes, setSizes] = useState([]);
  const [policy, setPolicy] = useState(null);
  const [recipeID, setRecipeID] = useState("");
  const [sizeName, setSizeName] = useState("");
  const [preview, setPreview] = useState(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [pending, setPending] = useState(() => pendingPolicyRequest(enrollScope));
  const [operationId, setOperationId] = useState("");
  const token = useRef(null);
  const reloadToken = useRef(null);
  const active = useRef(null);
  const formRef = useRef(null);
  useEffect(() => () => { active.current?.abort(); active.current = null; }, []);

  const enrolledPools = new Set((scopes || []).map(s => s.pool_id));
  const candidates = (catalog?.recipes || []).filter(r => r.purpose === "prepare_first_birth" && !enrolledPools.has(r.pool));
  const recipe = candidates.find(r => r.id === recipeID);
  const eligible = recipe ? eligibleMappingSizes(sizes, recipe, generation) : [];
  const selectedSize = eligible.find(p => p.name === sizeName);
  const group = policy?.groups?.find(g => g.id === recipe?.group);
  const createGroup = !!recipe && !!policy && !group;

  async function load() {
    if (active.current || !readMappings || !readProfiles) return;
    const op = new AbortController();
    active.current = op;
    const timer = setTimeout(() => op.abort(), 15000);
    setBusy(true); setMessage(""); setPreview(null);
    try {
      const [mappings, savedSizes] = await Promise.all([readMappings(), readProfiles({reader:"expansion"})]);
      if (active.current !== op || op.signal.aborted) return;
      setCatalog(mappings);
      setSizes(savedSizes.profiles || []);
      if (readPolicy) {
        try {
          const saved = await readPolicy();
          if (active.current !== op || op.signal.aborted) return;
          setPolicy(saved.policy);
        } catch { if (active.current === op) setPolicy(null); }
      }
    } catch (err) {
      if (active.current === op) setMessage(err.message || "Available enrollments could not be loaded.");
    } finally {
      clearTimeout(timer);
      if (active.current === op) { active.current = null; setBusy(false); }
    }
  }

  async function reloadBundles() {
    if (active.current || !generation) return;
    const credential = reloadToken.current?.value || "";
    if (!/^[a-f0-9]{64}$/.test(credential)) { setMessage("Enter the management token to reload staged enrollment bundles."); return; }
    reloadToken.current.value = "";
    const op = new AbortController();
    active.current = op;
    const timer = setTimeout(() => op.abort(), 15000);
    setBusy(true); setMessage("");
    try {
      await reloadFleetEnrollments(credential, generation, { signal: op.signal });
      if (active.current !== op) return;
      setMessage("Staged enrollments reloaded. Loading available scopes…");
    } catch (err) {
      if (active.current === op) setMessage(err.message);
      return;
    } finally {
      clearTimeout(timer);
      if (active.current === op) { active.current = null; setBusy(false); }
    }
    await load();
  }

  function buildDraft() {
    if (!recipe || !selectedSize) throw new Error("Select a staged server/pool recipe and a compatible saved size.");
    const form = formRef.current;
    const hostBudget = readBudget(form, "host");
    const poolBudget = readBudget(form, "pool");
    if (["cpu_millis", "ram_mib", "disk_mib", "runners"].some(k => poolBudget[k] > hostBudget[k]))
      throw new Error("Pool budget cannot exceed the host budget.");
    const weight = Number(new FormData(form).get("repo_weight") || "1");
    const priority = Number(new FormData(form).get("repo_priority") || "0");
    if (!Number.isSafeInteger(weight) || weight < 1 || !Number.isSafeInteger(priority) || priority < 0)
      throw new Error("Enter a positive repository weight and a non-negative priority.");
    const draft = {
      recipe: recipe.id,
      recipe_revision: recipe.revision,
      size_profile: selectedSize.name,
      resources: { cpu_millis: selectedSize.cpu_millis, ram_mib: selectedSize.ram_mib, disk_mib: selectedSize.disk_mib, runners: 1 },
      host_budget: hostBudget,
      pool_budget: poolBudget,
      repository_weight: weight,
      repository_priority: priority,
    };
    if (!policy || group?.parent_id) throw new Error("Reload the policy and verify the commissioned outer group.");
    draft.group_id = recipe.group;
    if (createGroup) {
      const name = String(new FormData(form).get("new_group_name") || "").trim();
      if (!name) throw new Error("Enter a name for the new shared server group.");
      draft.new_group = {
        id: draft.group_id,
        name,
        hosts: [],
        repositories: [],
        pools: [],
        limit: readBudget(form, "group"),
      };
    }
    return draft;
  }

  async function review(event) {
    event.preventDefault();
    if (active.current || pending || !generation) return;
    const credential = token.current?.value || "";
    if (!/^[a-f0-9]{64}$/.test(credential)) { setMessage("Enter the separate 64-character management token."); return; }
    let draft;
    try { draft = buildDraft(); } catch (err) { token.current.value = ""; setMessage(err.message); return; }
    token.current.value = "";
    const op = new AbortController();
    active.current = op;
    const timer = setTimeout(() => op.abort(), 15000);
    setBusy(true); setMessage(""); setPreview(null);
    try {
      const result = await previewFleetScopeEnrollment(credential, generation, draft, { signal: op.signal });
      if (active.current !== op) return;
      if (result.host !== recipe.host || result.repository_id !== recipe.repository || result.pool_id !== recipe.pool ||
          result.group_id !== recipe.group || result.impact.new_group !== createGroup)
        throw new Error("The reviewed scope differs from the staged enrollment. Reload and review again.");
      setPreview({ ...result, draft, operationId: newFleetOperationID() });
    } catch (err) {
      if (active.current === op) setMessage(err.message);
    } finally {
      clearTimeout(timer);
      if (active.current === op) { active.current = null; setBusy(false); }
    }
  }

  async function apply(event) {
    event.preventDefault();
    if (active.current || pending || !preview || !generation) return;
    const credential = token.current?.value || "";
    if (!/^[a-f0-9]{64}$/.test(credential)) { setMessage("Enter the separate 64-character management token."); return; }
    const reason = String(new FormData(event.currentTarget).get("reason") || "").trim();
    if (!reason) { token.current.value = ""; setMessage("An audit reason is required."); return; }
    token.current.value = "";
    const op = new AbortController();
    active.current = op;
    const timer = setTimeout(() => op.abort(), 15000);
    setBusy(true); setMessage("");
    setOperationId(preview.operationId);
    rememberPolicyRequest(preview.operationId, enrollScope);
    setPending(preview.operationId);
    try {
      const receipt = await enrollFleetScope(credential, generation, { ...preview.draft, reason }, preview.review_sha256, { signal: op.signal, operationId: preview.operationId });
      if (active.current !== op) return;
      rememberPolicyRequest("", enrollScope); setPending("");
      const summary = `Server, repository and pool scope enrolled (audit event ${receipt.audit_sequence}). New placements remain paused until a fresh complete inventory succeeds and you enable the host and pool.`;
      setMessage(summary);
      setPreview(null);
      await onChanged?.(summary);
    } catch (err) {
      if (active.current !== op) return;
      if (!err.operationId) { rememberPolicyRequest("", enrollScope); setPending(""); }
      setMessage(err.message);
    } finally {
      clearTimeout(timer);
      if (active.current === op) { active.current = null; setBusy(false); }
    }
  }

  if (!generation || (!readMappings && !pending)) return null;
  return <section className="fleet-scope-enrollment" aria-label="Add server, repository and pool scope">
    <h4>Add server, repository &amp; pool after activation</h4>
    <p className="muted">Enrolls a deployment-staged host and disabled stock pool into this running writer without restarting existing CI. New servers join paused. Existing host budgets and repository scheduling settings stay unchanged. The pool starts at zero runners, and readiness resets until a fresh complete inventory covers every host. Native GARM registration and enabling the pool in GARM remain separate operator handoffs.</p>
    <details>
      <summary>Before enrolling a new pool</summary>
      <ol>
        <li>Have the site administrator register the repository and disabled pool in GARM. Verify the returned pool and repository IDs. Leave minimum idle at zero for workflow-bound runners.</li>
        <li>Match those IDs and the provider name in the managed stock reader and gateway approvals. Confirm the independent provider certificate and the writer’s approved host, repository and workflows.</li>
        <li>Stage the inventory reader, size recipe and lane template. Include the new demand scope on every participating host so competing jobs remain visible.</li>
        <li>After enrollment, wait for a complete inventory. Check host readiness, enable capacity and verify the native pool handoff before expecting a runner.</li>
      </ol>
      <p>If setup stops, keep the original bundle and approvals. Check the original request before retrying. A saved scope alone cannot verify all external services.</p>
    </details>
    {!preview && <>
      <button type="button" className="quiet" disabled={busy || !!pending} onClick={load}>{busy ? "Loading…" : catalog ? "Refresh available enrollments" : "Load available enrollments"}</button>
      {catalog && <form ref={formRef} onSubmit={review} aria-label="Review scope enrollment">
        {candidates.length === 0 ? <p>No unenrolled first-birth recipes are staged. Provision the host enrollment bundle on the writer, then reload staged enrollments.</p> : <>
          <label>Staged server / pool<select value={recipeID} onChange={e => { setRecipeID(e.target.value); setSizeName(""); setPreview(null); }} required>
            <option value="">Choose staged host and pool</option>
            {candidates.map(r => <option key={r.id} value={r.id}>{r.id} · {r.host} · repo {r.repository} · pool {r.pool}</option>)}
          </select></label>
          <label>Runner size<select value={sizeName} onChange={e => { setSizeName(e.target.value); setPreview(null); }} required>
            <option value="">Choose saved size</option>
            {eligible.map(p => <option key={p.name} value={p.name}>{p.name} · {p.cpu_millis / 1000} vCPU / {p.ram_mib} MiB RAM / {p.disk_mib} MiB disk</option>)}
          </select></label>
          <BudgetInputs prefix="host" label="Commissioned host budget" defaults={selectedSize ? { cpu_millis: 4000, ram_mib: 8192, disk_mib: 16384, runners: 1 } : null} />
          <BudgetInputs prefix="pool" label="Pool budget ceiling" defaults={selectedSize ? { cpu_millis: selectedSize.cpu_millis, ram_mib: selectedSize.ram_mib, disk_mib: selectedSize.disk_mib, runners: 1 } : null} />
          {recipe && (!policy || group?.parent_id ? <p role="alert">Reload the policy and verify the commissioned outer group before enrolling.</p> :
            <label>Shared server group<input readOnly value={recipe.group} />
              <span>{createGroup ? "Create a shared group with the commissioned ID." : group.name}</span>
            </label>)}
          {createGroup && <>
            <label>New group name<input name="new_group_name" maxLength={80} required placeholder="e.g. Build fleet" /></label>
            <BudgetInputs prefix="group" label="New shared group ceilings" defaults={{ cpu_millis: 4000, ram_mib: 8192, disk_mib: 16384, runners: 1 }} />
          </>}
          <label>Repository fairness weight<input name="repo_weight" type="number" min="1" max="4294967295" defaultValue="1" required /></label>
          <label>Repository scheduling priority<input name="repo_priority" type="number" min="0" max="1000000" defaultValue="0" required /></label>
          <label>Management write token<input ref={token} type="password" autoComplete="off" spellCheck={false} required disabled={busy} /></label>
          <button type="submit" disabled={busy || !!pending || !selectedSize || !policy || !!group?.parent_id}>Review scope enrollment</button>
        </>}
      </form>}
      {catalog && <div className="fleet-enrollment-reload">
        <label>Reload management write token<input ref={reloadToken} type="password" autoComplete="off" spellCheck={false} placeholder="Required to reload bundles" /></label>
        <button type="button" className="quiet" disabled={busy || !!pending} onClick={reloadBundles}>Reload staged enrollment bundles</button>
      </div>}
    </>}
    {preview && <form onSubmit={apply} aria-label="Confirm scope enrollment">
      <h5>Confirm scope enrollment</h5>
      <ImpactSummary preview={preview} />
      {preview.draft.new_group && <p>New group name: {preview.draft.new_group.name}</p>}
      <p>Profile <code>{preview.draft.size_profile}</code>: {preview.draft.resources.cpu_millis}m CPU · {preview.draft.resources.ram_mib} MiB RAM · {preview.draft.resources.disk_mib} MiB disk.</p>
      <p>Repository scheduling{preview.impact.new_repository ? "" : " (unchanged)"}: weight {preview.impact.repository_weight}, priority {preview.impact.repository_priority}.</p>
      <p>Host budget{preview.impact.new_host ? "" : " (unchanged)"}: {preview.impact.host_budget.cpu_millis}m / {preview.impact.host_budget.ram_mib} MiB / {preview.impact.host_budget.disk_mib} MiB / {preview.impact.host_budget.runners} runner(s). Pool ceiling: {preview.draft.pool_budget.cpu_millis}m / {preview.draft.pool_budget.ram_mib} MiB / {preview.draft.pool_budget.disk_mib} MiB / {preview.draft.pool_budget.runners} runner(s).</p>
      <p className="drain-warning">Applying resets admission readiness until a fresh complete post-barrier inventory succeeds across every configured host. Existing allocations, running jobs, and historical charges are preserved. Original request <code>{preview.operationId}</code>.</p>
      <label>Audit reason<input name="reason" maxLength={256} required placeholder="No credentials or sensitive data" /></label>
      <label>Management write token<input ref={token} type="password" autoComplete="off" spellCheck={false} required disabled={busy} /></label>
      <button type="submit" disabled={busy}>{busy ? "Enrolling…" : "Enroll scope (starts paused)"}</button>
      <button type="button" className="quiet" disabled={busy} onClick={() => { if (token.current) token.current.value = ""; setPreview(null); setMessage(""); }}>Cancel review</button>
    </form>}
    {message && <p role="status">{message}</p>}
    <PolicyReceipt generation={generation} kind="enroll_active_scope" pending={pending} onConfirmed={id => {
      if (id === pending || id === operationId) {
        rememberPolicyRequest("", enrollScope); setPending(""); setPreview(null);
        setMessage("Original scope enrollment verified. Reload commissioned pools to enable the host and pool after reconciliation.");
        onChanged?.();
      }
    }} />
  </section>;
}

export function FleetScopeDetachment({ scope, generation, revision, onChanged }) {
  const [preview, setPreview] = useState(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [pending, setPending] = useState(() => pendingPolicyRequest(detachScope));
  const token = useRef(null);
  const active = useRef(null);
  useEffect(() => () => { active.current?.abort(); active.current = null; }, []);

  if (!generation) return null;

  function review() {
    if (active.current || pending) return;
    setMessage("");
    setPreview({ awaitingToken: true, operationId: newFleetOperationID() });
  }

  async function runPreview(event) {
    event.preventDefault();
    if (active.current || pending) return;
    const credential = token.current?.value || "";
    if (!/^[a-f0-9]{64}$/.test(credential)) { setMessage("Enter the separate 64-character management token."); return; }
    token.current.value = "";
    const op = new AbortController();
    active.current = op;
    const timer = setTimeout(() => op.abort(), 15000);
    setBusy(true); setMessage("");
    try {
      const change = { host: scope.host, group_id: scope.group_id, repository_id: scope.repository_id, pool_id: scope.pool_id, revision };
      const result = await previewFleetScopeDetachment(credential, generation, change, { signal: op.signal });
      if (active.current !== op) return;
      setPreview({ ...result, change, operationId: newFleetOperationID() });
    } catch (err) {
      if (active.current === op) { setPreview(null); setMessage(err.message); }
    } finally {
      clearTimeout(timer);
      if (active.current === op) { active.current = null; setBusy(false); }
    }
  }

  async function apply(event) {
    event.preventDefault();
    if (active.current || pending || !preview?.review_sha256 || preview.blockers?.length) return;
    const credential = token.current?.value || "";
    if (!/^[a-f0-9]{64}$/.test(credential)) { setMessage("Enter the separate 64-character management token."); return; }
    const reason = String(new FormData(event.currentTarget).get("reason") || "").trim();
    if (!reason) { token.current.value = ""; setMessage("An audit reason is required."); return; }
    token.current.value = "";
    const op = new AbortController();
    active.current = op;
    const timer = setTimeout(() => op.abort(), 15000);
    setBusy(true); setMessage("");
    rememberPolicyRequest(preview.operationId, detachScope);
    setPending(preview.operationId);
    try {
      const receipt = await detachFleetScope(credential, generation, { ...preview.change, review_sha256: preview.review_sha256, reason }, { signal: op.signal, operationId: preview.operationId });
      if (active.current !== op) return;
      rememberPolicyRequest("", detachScope); setPending("");
      setPreview(null);
      const summary = `Scope detached from controller placement (audit event ${receipt.audit_sequence}). Audit, job, profile and domain history were preserved; native GARM and GitHub were not modified.`;
      setMessage(summary);
      await onChanged?.(summary);
    } catch (err) {
      if (active.current !== op) return;
      if (!err.operationId) { rememberPolicyRequest("", detachScope); setPending(""); }
      setMessage(err.message);
    } finally {
      clearTimeout(timer);
      if (active.current === op) { active.current = null; setBusy(false); }
    }
  }

  return <div className="fleet-scope-detachment">
    {!preview && <button type="button" className="quiet" disabled={busy || !!pending} onClick={review}>Review drain &amp; detach</button>}
    {preview?.awaitingToken && <form onSubmit={runPreview} aria-label="Preview scope detachment">
      <p>Preview safe detachment for pool <code>{scope.pool_id}</code> on <code>{scope.host}</code> (repository <code>{scope.repository_id}</code>).</p>
      <label>Management write token<input ref={token} type="password" autoComplete="off" spellCheck={false} required disabled={busy} /></label>
      <button type="submit" disabled={busy}>Check detachment readiness</button>
      <button type="button" className="quiet" disabled={busy} onClick={() => { if (token.current) token.current.value = ""; setPreview(null); setMessage(""); }}>Cancel</button>
    </form>}
    {preview?.review_sha256 && preview.blockers.length === 0 && <form onSubmit={apply} aria-label="Confirm scope detachment">
      <p><strong>Detach pool <code>{preview.pool_id}</code> from active placement.</strong></p>
      <ImpactSummary preview={preview} />
      <ul>
        {preview.impact.repository_removed && <li>Removes repository <code>{preview.repository_id}</code> from controller policy (its last pool).</li>}
        {preview.impact.host_removed && <li>Removes server <code>{preview.host}</code> from the active fleet and revokes its controller enrollment and monitor adoption.</li>}
        <li>Preserves all historical allocations, job records, size profiles, native domain bindings and audit events.</li>
        <li>Keep the original provider routes and approvals through retirement. Withdraw them only after verifying the detachment receipt.</li>
        <li>Does not unregister the pool or repository in native GARM and never deletes the GitHub repository.</li>
      </ul>
      <p>Original request <code>{preview.operationId}</code>.</p>
      <label>Audit reason<input name="reason" maxLength={256} required placeholder="No credentials or sensitive data" /></label>
      <label>Management write token<input ref={token} type="password" autoComplete="off" spellCheck={false} required disabled={busy} /></label>
      <button type="submit" disabled={busy || preview.blockers.length > 0}>{busy ? "Detaching…" : "Confirm detach drained scope"}</button>
      <button type="button" className="quiet" disabled={busy} onClick={() => { if (token.current) token.current.value = ""; setPreview(null); setMessage(""); }}>Cancel</button>
    </form>}
    {preview?.review_sha256 && preview.blockers.length > 0 && <div role="status" className="drain-warning">
      <p>Detachment is blocked until these conditions clear:</p>
      <p>Charged runners on this pool: {preview.impact.charged_runners}</p>
      <ul>{preview.blockers.map((b, i) => <li key={i}>{b}</li>)}</ul>
      <button type="button" className="quiet" onClick={() => setPreview(null)}>Close</button>
    </div>}
    {message && <p role="status">{message}</p>}
    <PolicyReceipt generation={generation} kind="detach_active_scope" pending={pending} onConfirmed={id => {
      if (id === pending) {
        rememberPolicyRequest("", detachScope); setPending(""); setPreview(null);
        setMessage("Original scope detachment verified. Reload commissioned pools to see the updated fleet.");
        onChanged?.();
      }
    }} />
  </div>;
}

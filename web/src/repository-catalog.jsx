import {useRepositorySelection} from "./repository-selection.jsx";
import React, { useEffect, useRef, useState } from "react";

function matchesListing(row, review) {
  return row && ["id", "owner_id", "owner", "name"].every(
    field => review.repository[field] === row[field]);
}

export function RepositoryCatalog({ read }) {
  const [rows, setRows] = useState(null);
  const [selected, setSelected] = useState("");
  const [review, setReview] = useState(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const {plan, setPlan} = useRepositorySelection();
  const candidate = rows?.find(row => row.id === selected);
  const changed = review && !matchesListing(candidate, review);
  const running = useRef(null);
  useEffect(() => () => {
    running.current?.abort();
    running.current = null;
  }, []);

  async function request(id) {
    if (running.current) return;
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setFailed(false);
    setReview(null);
    if (id === undefined) {
      setPlan([]);
      setRows(null);
      setSelected("");
    }
    try {
      const result = await read({id, signal: controller.signal});
      if (running.current !== controller || controller.signal.aborted) return;
      if (id === undefined) setRows(result.repositories);
      else {
        if (!matchesListing(candidate, result) || result.archived || result.disabled) {
          setPlan(previous => previous.filter(row => row.id !== id));
        }
        setReview(result);
      }
    } catch {
      if (running.current === controller && !controller.signal.aborted) {
        setFailed(true);
        setPlan([]);
      }
    } finally {
      if (running.current === controller) {
        running.current = null;
        setBusy(false);
      }
    }
  }

  return <section id="github-repository-catalog" className="card management" aria-busy={busy}>
    <h2>GitHub repository catalog</h2>
    <p className="muted">Read-only view of repositories selected for the configured GitHub App. Registration is unavailable. This view cannot link repositories, change pools or enable scaling.</p>
    <p>Open <a href="https://github.com/settings/installations" target="_blank" rel="noopener noreferrer" referrerPolicy="no-referrer">personal GitHub App settings</a> or the owning organization’s Installed GitHub Apps and choose Configure. Save the selected repositories and refresh here. Removing access does not drain runners or unlink pools.</p>
    <button type="button" className="secondary" disabled={busy} onClick={() => void request(undefined)}>
      {rows === null ? "Load repository catalog" : "Refresh repository catalog"}
    </button>
    {failed && <p role="alert">GitHub repository information is unavailable. No changes were made. Check the installation, selected access and gateway pins, then reload the catalog.</p>}
    {rows?.length === 0 && <p role="status">No repositories were observed in the configured installation. Check the repository selection in GitHub.</p>}
    {rows?.length > 0 && <>
      <p role="status">{rows.length} repositories observed. Review reads the selected repository again.</p>
      <label htmlFor="github-repository-candidate">Repository</label>
      <select id="github-repository-candidate" value={selected} disabled={busy} onChange={(event) => {
        setSelected(event.target.value);
        setReview(null);
        setFailed(false);
      }}>
        <option value="">Select a repository</option>
        {rows.map((row) => <option key={row.id} value={row.id}>{row.owner}/{row.name}</option>)}
      </select>
      <button type="button" className="secondary" disabled={busy || !selected} onClick={() => void request(selected)}>
        Review repository
      </button>
    </>}
    {review && <div role="status">
      <strong>{review.repository.owner}/{review.repository.name}</strong>
      <p>Repository ID: {review.repository.id}. Owner ID: {review.repository.owner_id}. Archived: {review.archived ? "Yes" : "No"}. Disabled: {review.disabled ? "Yes" : "No"}.</p>
      {changed ? <p>Identity changed since listing. Refresh the catalog and verify the new details.</p>
        : review.archived || review.disabled ? <p>Onboarding blocked. Resolve the archived or disabled state in GitHub and review again.</p>
        : <button type="button" disabled={busy || plan.some(row => row.id === selected)}
            onClick={() => setPlan([...plan, review.repository])}>Add to onboarding checklist</button>}
    </div>}
    {plan.length > 0 && <section aria-label="Repository onboarding checklist">
      <h3>Onboarding checklist ({plan.length})</h3>
      <p>Review another repository to add it here. This temporary list clears on catalog reload, read failure or disconnect. Recheck access before commissioning each repository.</p>
      <ul>{plan.map(row => <li key={row.id}>
        <strong>{row.owner}/{row.name}</strong> · GitHub repository {row.id} · owner {row.owner_id}{" "}
        {row.registration ? <>· Verified GARM registration <code>{row.registration}</code>{" "}</> : "· Awaiting verified registration "}
        <button type="button" className="quiet" disabled={busy} onClick={() => setPlan(plan.filter(item => item.id !== row.id))}>Remove {row.name} from checklist</button>
      </li>)}</ul>
      <ol>
        <li>Verify each registration in stock GARM or register it there with the approved GARM credential. Keep its returned UUID separate from the GitHub ID.</li>
        <li>Open <a href="#servers">Servers</a> and inspect the commissioned setup target. Verify the identity and credential in Stock GARM repository handoff. If unavailable, ask the administrator to commission that target.</li>
        <li>Stage a disabled pool for each approved route. In the active writer, open Repositories → Commissioned pools to review and enroll each staged scope. Keep guarded minimum idle at zero.</li>
        <li>For linked pools in this console, open <a href="#broker-policy">capacity policy</a>. Assign selected pools to a draft group, set ceilings, priorities and weights, then review and save. Clearing the checklist leaves edited drafts intact.</li>
        <li>On a separate writer, match the verified UUIDs there. Load commissioned pools and review each eligible placement before enabling it. The writer requires fresh inventory and approved demand.</li>
      </ol>
    </section>}
  </section>;
}

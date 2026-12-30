import {InstallationReview} from "./installation-review.jsx";
import {PrivatePlan} from "./private-plan.jsx";
import {RepositoryJourney} from "./repository-journey.jsx";
import {checklistFields,reviewChecklist} from "./repository-journey.js";
import {repositoryTransitions} from "./broker-policy-assistance.js";
import {downloadHistory} from "./comparisons.js";
import {validatePlan,savedPlan,discardPlan,resumePlan} from "./operator-preferences.js";
import {useRepositorySelection} from "./repository-selection.jsx";
import React, { useEffect, useRef, useState } from "react";

function matchesListing(row, review) {
  return row && ["id", "owner_id", "owner", "name"].every(
    field => review.repository[field] === row[field]);
}

export function RepositoryCatalog({ read, scenario = undefined }) {
  const [transitions,track]=useState([]);
  const [rows, setRows] = useState(null);
  const [selected, setSelected] = useState("");
  const [review, setReview] = useState(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const {plan, setPlan} = useRepositorySelection();
  const [query, setQuery] = useState("");
  const [saved,setSaved]=useState(savedPlan);
  const [resume,setResume]=useState("");
  const [picked, setPicked] = useState([]);
  const [progress, setProgress] = useState("");
  const visible = rows?.filter(r => (r.owner+"/"+r.name).toLowerCase().includes(query.trim().toLowerCase()));
  const candidate = rows?.find(row => row.id === selected);
  const changed = review && !matchesListing(candidate, review);
  const running = useRef(null);
  useEffect(() => () => {
    running.current?.abort();
    running.current = null;
  }, []);

  const credential=useRef(null);
  async function reopen(savedRows){
    if(running.current)return "Wait for the current read.";
    const token=credential.current.value;
    credential.current.value="";
    const op=new AbortController();
    running.current=op;
    setBusy(true);
    setReview(null);setResume("");setSelected("");setProgress("");setPicked([]);setQuery("");
    setPlan([]);track([]);setFailed(false);setRows(null);
    try{
      const listing=await read({signal:op.signal});
      const {accepted,progress}=await reviewChecklist(savedRows,listing.repositories,read,token,op.signal);
      if(op.signal.aborted || running.current!==op)return "Cancelled. No approvals restored.";
      setRows(listing.repositories);
      setPlan(accepted);track(progress);
      return accepted.length+" accessible "+(accepted.length===1?"row":"rows")+" restored for review. Recheck unverified handoffs in Servers.";
    }catch{
      if(!op.signal.aborted)setFailed(true);
      return "Unable to verify access. Saved progress remains private.";
    }finally{
      if(running.current===op){running.current=null;setBusy(false);}
    }
  }

  async function restore(file=null){
    if(running.current)return;
    const op=new AbortController();
    running.current=op;
    track([]);setBusy(true);setPicked([]);setProgress("");setPlan([]);setReview(null);setRows(null);setSelected("");setQuery("");setFailed(false);
    try{
      if(file&&file.size>250000)throw Error();
      const plan=file?validatePlan(JSON.parse(await file.text())):savedPlan();
      if(op.signal.aborted)return;
      if(!plan)throw Error();
      const listing=await read({signal:op.signal});
      const diff=await resumePlan(listing.repositories,plan);
      if(op.signal.aborted)return;
      setRows(listing.repositories);
      setPicked(diff.matches);
      setResume(diff.matches.length+" unchanged. "+diff.unavailable+" unavailable. Changed identities requiring review: "+
        (diff.changed.map(r=>r.owner+"/"+r.name).join(", ")||"none")+". Previously linked: "+diff.previous+
        ". Check and add the selected rows, then verify every native link again in Servers.");
    }catch{
      if(!op.signal.aborted){setSaved(savedPlan());setFailed(true);setResume("Check checklist format, seven-day expiry and current catalog access.");}
    }finally{
      if(running.current===op){running.current=null;setBusy(false);}
    }
  }

  async function request(id, batch = false) {
    if (running.current) return;
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setFailed(false);
    setReview(null);
    setProgress("");
    if (!batch && id === undefined) {
      setResume("");
      setPicked([]);
      setQuery("");
      setPlan([]);track([]);
      setRows(null);
      setSelected("");
    }
    try {
      if (batch) {
        const accepted = [];
        const blocked = [];
        for (const row of picked) {
          setProgress("Checking "+(accepted.length+blocked.length+1)+" of "+picked.length+"…");
          let result;
          try{result=await read({id:row.id, signal:controller.signal});}
          catch{if(controller.signal.aborted)return;blocked.push(row.owner+"/"+row.name);continue;}
          if (running.current !== controller || controller.signal.aborted) return;
          if (!matchesListing(row, result) || result.disabled || result.archived) blocked.push(row.owner+"/"+row.name);
          else accepted.push(result.repository);
        }
        setPlan(previous => [...previous.filter(p => !picked.some(r => r.id === p.id)), ...accepted]);
        setPicked([]);
        setProgress(accepted.length+" added to the checklist."+(blocked.length ?
          " Blocked after identity or access checks: "+blocked.join(", ")+". Refresh and review individually." : ""));
        return;
      }
      const result = await read({id, signal: controller.signal});
      if (running.current !== controller || controller.signal.aborted) return;
      if (id === undefined) {
        setRows(result.repositories);
        track(repositoryTransitions(plan,result.repositories).filter(c=>c.state!=="unchanged")
          .map(c=>({...c,origin:plan.find(row=>row.id===c.id)})));
      }
      else {
        if (!matchesListing(rows?.find(row=>row.id===id), result) || result.archived || result.disabled) {
          setPlan(previous => previous.filter(row => row.id !== id));
        }
        setReview(result);
      }
    } catch {
      if (running.current === controller && !controller.signal.aborted) {
        setProgress("");
        setFailed(true);
        setPlan(previous=>previous.filter(row=>id!==undefined && row.id!==id));
      }
    } finally {
      if (running.current === controller) {
        running.current = null;
        setBusy(false);
      }
    }
  }

  return <section id="github-repository-catalog" className="card management" aria-busy={busy}>
    <h2 id="catalog-start">GitHub repository catalog</h2>
    <InstallationReview/>
    <p className="muted">Choose repositories from one configured GitHub App installation. Registration is unavailable. Use stock GARM for registration and verify the result in Servers.</p>
    <p>Open <a href="https://github.com/settings/installations" target="_blank" rel="noopener noreferrer" referrerPolicy="no-referrer">personal GitHub App settings</a> or the owning organization’s Installed GitHub Apps and choose Configure. Save the selected repositories and refresh here. Removing access does not drain runners or unlink pools.</p>
    <button type="button" className="secondary" disabled={busy} onClick={() => void request(undefined)}>
      {rows === null ? "Load repository catalog" : "Refresh repository catalog"}
    </button>
    <p>Keep an encrypted seven-day checklist on a private browser. Resume replaces this selection and checks App access separately for each row.</p>
    <p>Saving again keeps previous handoff references for unchanged identities, including links that still need verification. Only a fresh status read can verify a link.</p>
    <label>Optional handoff management token for fresh status checks on resume
      <input type="password" autoComplete="off" ref={credential} disabled={busy}/>
    </label>
    <PrivatePlan kind="onboarding" disabled={busy} selection={checklistFields(plan,transitions)} onResume={reopen}/>
    <details><summary>Older checklist fingerprints</summary>
      <p>Legacy files recover possible matches only. Review each row again and discard older browser copies.</p>
      <label>Review a private checklist file <input type="file" accept=".json" disabled={busy} onChange={e=>{
        const file=e.target.files[0];e.target.value="";if(file)void restore(file);
      }}/></label>
      {saved&&<>
        <button disabled={busy} onClick={()=>{try{downloadHistory("selection.json",validatePlan(saved));}catch{setResume("Selection expired. Save the current checklist again.");}}}>Export checklist fingerprints</button>
        <button disabled={busy} onClick={()=>restore()}>Resume saved checklist</button>
        <button disabled={busy} onClick={()=>{try{discardPlan();setSaved(null);setResume("Saved checklist discarded. Current draft unchanged.");}catch{setResume("Clear site data to remove saved progress.");}}}>Discard saved checklist</button>
      </>}
    </details>
    {resume&&<p role="status">{resume}</p>}
    {busy && <button type="button" className="quiet" onClick={() => {
      running.current?.abort();
      running.current = null;
      setBusy(false);
      setProgress("Read cancelled. No new selections added.");
    }}>Cancel read</button>}
    {failed && <p role="alert">GitHub repository information is unavailable. No changes were made. Check the installation, selected access and gateway pins, then reload the catalog.</p>}
    {rows&&transitions.length>0&&<section aria-label="Changed repository identities">
      <h3>Progress since the prior checklist</h3>
      {transitions.map(row=><article key={row.id}>
        <strong>Original repository {row.id} · {row.state}</strong> · {row.linked?"previously linked":"link unverified"}
        {row.state==="renamed"? " Review the new name and original UUID." :
          !plan.some(p=>p.id===row.id)?" Ask the App owner to check current access and the registration operator to review outstanding work.":""}
        {!plan.some(p=>p.id===row.id)&&<button type="button" disabled={busy} onClick={()=>track(transitions.filter(r=>r.id!==row.id))}>Exclude {row.id} from next saved checklist</button>}
        {row.linked && row.state!=="registration verified again"&&<RepositoryJourney row={row.origin} scenario={scenario} historical/>}
      </article>)}
      <p>Current App selection grants no authority to change original jobs. Review the <a href="#garm-management">original registration and drain status</a> before withdrawal.</p>
    </section>}
    {rows?.length === 0 && <p role="status">No repositories were observed in the configured installation. Check the repository selection in GitHub.</p>}
    {rows?.length > 0 && <>
      <p role="status">{rows.length} repositories observed. Review reads the selected repository again.</p>
      <fieldset className="catalog-picker" disabled={busy}>
        <legend>Build an onboarding checklist</legend>
        <label>Find repositories <input type="search" value={query} onChange={e=>setQuery(e.target.value)} /></label>
        <div className="catalog-results">
          {!visible.length && <p>No match. Clear the search or check installation access.</p>}
          {visible.map(row => {
            const added = plan.some(p => p.id === row.id);
            return <label key={row.id}><input type="checkbox" checked={added || picked.includes(row)}
              disabled={added} onChange={e => {
                setProgress("");
                setPicked(e.target.checked ? [...picked,row] : picked.filter(p => p !== row));
              }}/>{row.owner}/{row.name}{added && " · On checklist"}</label>;
          })}
        </div>
        <button type="button" disabled={!picked.length} onClick={() => void request(undefined,true)}>Check and add selected ({picked.length})</button>
        {picked.length > 0 && <button type="button" className="quiet" onClick={()=>setPicked([])}>Clear selection</button>}
        {picked.some(r => !visible.includes(r)) && <p>Also selected outside this search: {picked.filter(r => !visible.includes(r)).map(r => r.owner+"/"+r.name).join(", ")}</p>}
      </fieldset>
      <p role="status">{progress}</p>
      <h3>Inspect one repository</h3>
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
            onClick={() => { setPicked(picked.filter(p => p.id !== selected)); setPlan([...plan, review.repository]); }}>Add to onboarding checklist</button>}
    </div>}
    {plan.length > 0 && <section aria-label="Repository onboarding checklist">
      <h3>Onboarding checklist ({plan.length})</h3>
      <p>Review another repository to add it here. Catalog reload and disconnect clear this list. A failed row check removes only that row. Recheck access before commissioning each repository.</p>
      <ul>{plan.map(row => <li key={row.id}>
        <strong>{row.owner}/{row.name}</strong> · GitHub repository {row.id} · owner {row.owner_id}{" "}
        {row.registration ? <>· Verified GARM registration <code>{row.registration}</code>{" "}</> : "· Awaiting verified registration "}
        <RepositoryJourney row={row} scenario={scenario}/>
        <button type="button" disabled={busy} onClick={()=>{setSelected(row.id);void request(row.id);}}>Recheck {row.name}</button>
        <button type="button" className="quiet" disabled={busy} onClick={() => {setPlan(plan.filter(item => item.id !== row.id));track(transitions.filter(item=>item.id!==row.id));}}>Remove {row.name} from checklist</button>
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

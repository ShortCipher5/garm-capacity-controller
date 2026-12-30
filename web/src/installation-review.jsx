import React,{useState} from "react";
import example from "./installation-example.js";
import {downloadHistory} from "./comparisons.js";
import {compareInstallations} from "./installation-review.js";

export function InstallationReview(){
  const [source,edit]=useState(JSON.stringify(example,null,2));
  const [result,set]=useState(null);
  function compare(){
    try{
      const f=JSON.parse(source);
      set(compareInstallations(f));
    }catch{set({error:true})}
  }
  return <details>
    <summary>Rehearse installation replacement offline</summary>
    <p>Use synthetic data only. Increment revision when facts change.
      Discovery changes leave the active checklist and routing authority untouched.
      A proposed rename requires fresh detail and registration review.</p>
    <label>Fictional installation comparison
      <textarea rows={8} maxLength={262144} value={source} onChange={e=>{edit(e.target.value);set(null)}}/>
    </label>
    <button type="button" onClick={compare}>Compare fixture installations</button>
    <button type="button" onClick={()=>{set(null);edit(JSON.stringify(example,null,2))}}>Cancel comparison</button>
    {result?.error&&<p role="alert">Check unique numeric identities, versions and catalog format.</p>}
    {result?.diff&&<>
      <p>Gained visibility · {result.diff.gained.map(r=>r.id).join(", ")||"none"}.
        Lost visibility · {result.diff.lost.map(r=>r.id).join(", ")||"none"}.</p>
      {result.diff.changes.map((row,i)=>{
        const {original,candidate}=result.receipts[i];
        return <article key={row.id}>
          <h4>Original {row.id} · {row.state}</h4>
          <p>{row.historical} historical observations.
            Proposed discovery · {row.proposed?row.proposed.owner+"/"+row.proposed.name:"held for review"}</p>
          <p>Original and proposed prerequisites share the same routing history. A visibility change cannot grant or revoke a route.</p>
          <ol>{original.checks.map((c,j)=><li key={c.name}>{c.name} · original revision {c.version??"unknown"} · {c.status}
            {" → "}proposed revision {candidate.checks[j].version??"unknown"} · {candidate.checks[j].status}</li>)}</ol>
          <p>First unresolved prerequisite · original {original.firstUnresolved??"none in fixture"} · proposed {candidate.firstUnresolved??"none in fixture"}</p>
          <button type="button" onClick={()=>downloadHistory("onboarding-receipt.json",{original,candidate})}>Export redacted receipt</button>
        </article>
      })}
    </>}
  </details>
}

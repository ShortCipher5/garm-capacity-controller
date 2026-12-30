import React,{useState} from "react";
import example from "./installation-example.js";
import {downloadHistory} from "./comparisons.js";
import {installationDiff,onboardingReceipt} from "./installation-review.js";

export function InstallationReview(){
  const [source,edit]=useState(JSON.stringify(example,null,2));
  const [result,set]=useState(null);
  function compare(){
    try{
      const f=JSON.parse(source);
      const diff=installationDiff(f.previous,f.candidate,f.usage);
      const receipts=f.previous.map(row=>onboardingReceipt(f.revision,row,f.evidence));
      set({diff,receipts});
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
        const receipt=result.receipts[i];
        return <article key={row.id}>
          <h4>Original {row.id} · {row.state}</h4>
          <p>{row.historical} historical observations.
            Proposed discovery · {row.proposed?row.proposed.owner+"/"+row.proposed.name:"held for review"}</p>
          <ol>{receipt.checks.map(c=><li key={c.name}>{c.name} · revision {c.version??"unknown"} · {c.status}</li>)}</ol>
          <p>First unresolved prerequisite · {receipt.firstUnresolved??"none in fixture"}</p>
          <button type="button" onClick={()=>downloadHistory("onboarding-receipt.json",receipt)}>Export redacted receipt</button>
        </article>
      })}
    </>}
  </details>
}

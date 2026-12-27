import React from "react";
import {OperatorConsole} from "./operator-console.jsx";
export default function Recovery(){
  return <OperatorConsole path="runner-recovery" title="Runner recovery">{({enabled,view:v},run)=><>
    <p>{enabled?"Retirement recovery enabled. Each original needs explicit approval.":"Read-only plan. Retirement recovery is disabled."} A timeout, missing observation or failed create leaves capacity charged.</p>
    {v.unmatched>0&&<p role="alert">{v.unmatched} unmatched lane records. Reconcile ownership before starting recovery.</p>}
    <h2>Retained work · {v.total}</h2>
    {v.candidates.map(r=><details key={r.kind+r.charge}>
      <summary>{r.host} · {r.kind} · {r.stage} · {r.owner}</summary>
      <p>{r.reason}</p><p>Pool {r.pool} · charge {r.charge}</p>
      {r.request&&<p>Original request {r.request} · {r.original||"original unverified"}</p>}
      {r.review&&!v.jobs.some(j=>j.target.allocation===r.allocation)?
        <button disabled={!enabled||v.unmatched>0} onClick={()=>run({action:"start",allocation:r.allocation,review:r.review})}>Authorize original owner to finish retirement</button>
        :<p>Check the journal. No new lifecycle action available here.</p>}
    </details>)}
    <button disabled={!v.offset} onClick={()=>run({action:"page",offset:Math.max(0,v.offset-100)})}>Previous</button>
    <button disabled={v.offset+100>=v.total} onClick={()=>run({action:"page",offset:v.offset+100})}>Next</button>
    <h2>Open recovery work · {v.jobs.length}</h2>
    {v.jobs.map(j=><article key={j.intent}>
      <strong>{j.target.host} · {j.state} · attempt {j.attempts} of 5</strong>
      <p>{j.target.charge} · {j.result} {j.next&&"Next check no earlier than "+new Date(j.next).toLocaleString()}</p>
      {["escalated","paused"].includes(j.state)?
        <button disabled={!enabled} onClick={()=>run({action:"resume",allocation:j.target.allocation,review:j.revision})}>Resume with fresh verification</button>:
        <button disabled={!enabled} onClick={()=>run({action:"pause",allocation:j.target.allocation,review:j.revision})}>Pause further attempts</button>}
    </article>)}
    <h2>Recent recovery history</h2>
    {v.history.map(j=><details key={j.revision}><summary>{j.at} · {j.state} · {j.target.host}</summary><pre>{JSON.stringify(j,null,2)}</pre></details>)}
  </>}</OperatorConsole>
}

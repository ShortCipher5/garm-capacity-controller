import React from "react";
import {OperatorConsole} from "./operator-console.jsx";
import {useFreshReport} from "./fresh-report.jsx";

const when=t=>t?new Date(t).toLocaleString():"—";
function List({v,run=undefined}){
 return <>
  <p>Generation {v.generation} · observed {when(v.observed_at)}. Publication times describe successful worker passes. A runner can still require reconciliation after a successful pass.</p>
  {v.rows.map(r=><section key={r.name}>
   <h3>{r.name} · {r.state}</h3>
   <p>{r.owner} · {r.interval_seconds||"—"} s interval · {r.timeout_seconds||"—"} s deadline · {r.retry}</p>
   {r.state!=="disabled"&&<>
    <p>Started {when(r.started)} · finished {when(r.finished)} · next {when(r.next)} · overdue {r.overdue_seconds} s</p>
    <p>Last success {when(r.last_success)} · lag {r.lag_seconds??"unknown"} s · muted alerts {r.muted_alerts}</p>
    <p>Source {when(r.source_at)} · age {r.source_age_seconds??"unknown"} s · {r.source_until?Date.parse(r.source_until)<=Date.now()?"expired":"valid until "+when(r.source_until):"no source lease"}</p>
    {r.failure&&<p role="alert">{r.failure} · {r.consecutive_failures} consecutive failures. Prior output is historical.</p>}
    {run&&r.actions?.map(action=><button key={action} onClick={()=>run({action,name:r.name,revision:r.revision})}>{action==="run"?"Run now":action} {r.name}</button>)}
   </>}
  </section>)}
 </>
}
export function Workers({read,scope}){
 const [v,error,refresh]=useFreshReport(read,"workers",scope);
 return <section className="card" id="workers"><h2>Background jobs</h2>
  {v?<List v={v}/>:<p role="status">{error?"Worker status unknown. Check access and server version.":"Reading worker status…"}</p>}
  <button onClick={refresh}>Refresh workers</button>
 </section>
}
export default function Manage(){
 return <OperatorConsole title="Background job controls" path="worker-control">{({view},run)=><>
  <p>Controls apply to this writer process. A restart restores configured schedules. Refresh for the current state after requesting a run. Scheduled recovery stays under its own approval and journal.</p>
  <List v={view} run={run}/>
 </>}</OperatorConsole>
}

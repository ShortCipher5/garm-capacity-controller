import React,{useState} from "react";
import {grouped,time} from "./observation-review.js";

const endings=["cancelled","superseded","unserved"];
const outcomes=["started",...endings,"waiting","unknown"];

// Count provider attempts once. A first sighting is a lower bound on queue
// age and never an exact arrival. Freeze outcomes at the end of the window.
function observation(j,from,to) {
  const facts=j.rows.filter(e=>e.confidence!=="inferred" && time(e)<to);
  const queue=facts.filter(e=>e.kind==="queued");
  const anchor=queue[0] || facts.find(e=>["queue_observed","execution_started","completed",...endings].includes(e.kind)) || facts[0];
  if(!anchor || time(anchor)<from)return null;
  const starts=facts.filter(e=>e.kind==="execution_started");
  const complete=facts.filter(e=>e.kind==="completed");
  const terminal=facts.filter(e=>endings.includes(e.kind));
  const kinds=new Set(terminal.map(e=>e.kind));
  if(endings.includes(complete[0]?.result))kinds.add(complete[0].result);
  const start=starts[0],finish=complete[0], end=finish||terminal[0];
  const conflict=j.conflicts.length>0 || queue.length>1 || starts.length>1 || complete.length>1 ||
    kinds.size>1 || terminal.length>1 || (start && terminal.length && time(terminal[0])<time(start)) || (start && (time(start)<time(anchor) || (end && time(end)<time(start)))) ||
    (end && time(end)<time(anchor)) || (finish && terminal.length && !kinds.has(finish.result)) ||
    (start && kinds.has("unserved"));
  const state=conflict?"unknown":kinds.size?[...kinds][0]:start?"started":finish?"unknown":
    facts.some(e=>["queued","queue_observed"].includes(e.kind))?"waiting":"unknown";
  return {attempt:j.conflicts.includes("attempt")?null:j.attempt,exact:queue.length===1 && !conflict,
    state,started:!conflict && !!start,completed:!conflict && !!finish,
    seconds:!conflict && start && end ? (time(end)-time(start))/1000 : null};
}

export function demandCoverage(jobs,from,to,partial,events,coverage={}) {
  const groups=grouped(jobs,j=>JSON.stringify([j.repository,!!j.rows[0]?.synthetic]));
  return groups.map(([key,list])=>{
    const [repo,synthetic]=JSON.parse(key);
    const attempts=list.map(j=>observation(j,from,to)).filter(Boolean);
    const counts=Object.fromEntries(outcomes.map(k=>[k,attempts.filter(a=>a.state===k).length]));
    const exact=attempts.filter(a=>a.exact);
    const seen=attempts.filter(a=>a.started).length;
    const completed=attempts.filter(a=>a.completed).length;
    const potential=attempts.filter(a=>!a.started && ["waiting","unknown","unserved"].includes(a.state)).length;
    const outage=events.some(e=>e.kind==="outage" && !!e.synthetic===synthetic &&
      (!e.repository || e.repository===repo) && time(e)<to && (!e.until || Date.parse(e.until)>from));
    const gaps=[partial && "More pages",coverage.filtered && "Filtered history",
      coverage.removed>0 && "Archive has removals",!(coverage.retention*86400000>=to-from) && "Retention incomplete or unknown",outage && "Observation outage",!attempts.length && "No records",
      exact.length<attempts.length && "Missing or ambiguous arrivals",counts.unknown>0 && "Unknown outcomes",
      attempts.some(a=>!a.attempt) && "Unknown attempt number"].filter(Boolean);
    return {repo,synthetic,counts,completed,seen,upper:seen+potential,exact:exact.length,total:attempts.length,
      first:attempts.filter(a=>a.attempt===1).length,retry:attempts.filter(a=>a.attempt>1).length,
      seconds:attempts.reduce((n,a)=>n+(a.seconds||0),0),paired:attempts.filter(a=>a.seconds!=null).length,gaps};
  });
}

export function DemandCoverage({jobs,events,asOf,partial,Grid,coverage}){
  const [days,select]=useState(7);
  const start=asOf-days*86400000;
  const rows=demandCoverage(jobs,start,asOf,partial,events,coverage);
  return <details>
    <summary>Demand beyond completed jobs</summary>
    <label>Window in days <select value={days} onChange={e=>select(Number(e.target.value))}>
      {[1,7,14,30].map(n=><option key={n}>{n}</option>)}
    </select></label>
    <p>{new Date(start).toISOString()} up to {new Date(asOf).toISOString()} (exclusive).
      Attempts are grouped by original provider job. Exact queue events locate arrivals.
      A sighting without an arrival is included by first evidence only. Earlier arrivals stay in their original window.</p>
    {!rows.length && <p>No arrival history available. Demand unknown.</p>}
    <Grid head={["Repository","Exact arrivals / attempts","First / retry / unknown","Coverage gaps","Started outcome","Cancelled","Superseded","Unserved","Waiting last seen","Unknown"]}
      rows={rows.map(r=>[r.repo+(r.synthetic?" · synthetic":""),r.exact+" / "+r.total,
        [r.first,r.retry,r.total-r.first-r.retry].join(" / "),r.gaps.join(" · ")||"No known gaps in recorded attempts",
        ...outcomes.map(k=>r.counts[k])])}/>
    <p>Scenarios count observed starts, then add one possible start per waiting, unserved or unknown attempt without a start.
      Cancelled or superseded work contributes only a witnessed start and paired execution time.
      These are counts within recorded demand. Missing arrivals outside the archive have no finite upper estimate.</p>
    <Grid head={["Repository","Completion events only","Observed starts","Possible starts","Paired seconds / pairs","Planning status"]}
      rows={rows.map(r=>[r.repo+(r.synthetic?" · synthetic":""),r.completed,r.seen,r.upper,
        r.paired?r.seconds.toFixed(1)+" / "+r.paired:"Unavailable",
        r.gaps.length?"Defer · incomplete evidence":"Check independent arrival coverage before estimating capacity"])}/>
  </details>;
}

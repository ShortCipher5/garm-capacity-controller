import React,{useState} from "react";
import {studies} from "./scheduling-study.js";

function Table({headers,rows}){
  return <div className="table-wrap"><table><thead><tr>{headers.map(h=><th key={h} scope="col">{h}</th>)}</tr></thead>
    <tbody>{rows.map((cells,i)=><tr key={i}>{cells.map((c,k)=><td key={k}>{c??"—"}</td>)}</tr>)}</tbody></table></div>;
}
const route = j=>j.start==null?"Unplaced":"H"+j.host+" at "+j.start/1000+" s";
export function SchedulingStudy(){
  const [selected,choose]=useState(null);
  const [cases,setCases]=useState([]);
  const s=cases[selected];
  return <details onToggle={e=>{if(e.currentTarget.open && !cases.length){
    setCases(studies());choose(0);
  }}}>
    <summary>Compare placement decisions · synthetic queue</summary>
    <p>Replays use only explicit self-hosted routes and fixed durations. Time is in seconds. Group and repository
      summaries describe the same placements. Do not add them. Share preference compares occupied slots divided by weight.
      Aged work takes precedence after 1,800 seconds only when it fits. No live settings change.</p>
    <label>Workload <select value={selected??""} onChange={e=>choose(+e.target.value)}>
      {cases.map(({name},i)=><option key={name} value={i}>{name}</option>)}</select></label>
    {s && <>
      <p>{s.machines.map((m,i)=>"H"+i+" · "+m.join(" / ")).join(" · ")} mCPU / RAM MiB / disk MiB / slots.
        {s.name.includes("release") && " Proposal reserves H0 for B during seconds 0–60. Only the maintenance examples remove H1 in both runs. Each window begins independently."}
        {s.name.includes("Aging") && " C has priority 2 and proposed weight 2. A0 occupies the host before H can fit."}
        {s.name.includes("burst") && " Compare weights or placement while preserving the same demand."}</p>
      <p>{s.delta.first==null?"No changed placement.":"First changed placement at "+s.delta.first/1000+" s."}
        Unplaced jobs have no predicted wait. Cancellations are separate from unmet demand.</p>
      <Table headers={["Plan","Completed / by 60 s","Unserved","Cancelled","Elapsed s","Execution s","Unused reserve s","Idle resource seconds in host units"]}
        rows={[s.base,s.change].map((r,i)=>[i?"Proposal":"Reference",
          r.completed+" / "+r.placements.filter(j=>j.end<=60000).length,r.unserved,r.cancelled,r.elapsed,
          r.placements.reduce((n,j)=>n+(j.runtime||0)/1000,0),r.unused,r.idleResources.join(" / ")])}/>
      <Table headers={["Plan","Scope","Served","Median s","P95 s","Worst s","Unserved","Cancelled"]}
        rows={[s.base,s.change].flatMap((r,i)=>[r.byRepo,r.byGroup].flatMap((list,g)=>list.map(x=>[
          i?"Proposal":"Reference",(g?"Group ":"Repository ")+x.repo,x.count,x.median,x.tail,x.worst,x.unserved,x.cancelled])))}/>
      <Table headers={["Job / group","Arrival / duration s","Size / original routes","Weight","Reference","Proposal","Wait s","Proposal constraints and competing choice"]}
        rows={s.trace.map((j,i)=>{
          const before=s.base.placements[i], after=s.change.placements[i];
          return [j.jobID+" / "+j.group,j.at/1000+" / "+j.runtime/1000,j.profile+" / "+(j.routes.map(h=>"H"+h).join(", ")||"None"),
            j.weight+" → "+s.proposal[i].weight,route(before),route(after),
            (before.wait??"—")+" → "+(after.wait??"—"),s.delta.explain(after)];
        })}/>
      <p>Inspect the first changed placement and each competing choice. A constraint can be encountered before a later placement succeeds.
        Retain ordinary weights unless repeated gains survive shifted releases and maintenance. Review acceptable tail waits under G04 and G13.</p>
    </>}
  </details>;
}

import React from "react";
import {time, percentile} from "./observation-review.js";

export function Alternatives({decision,Grid}) {
  if (!decision.alternatives?.length) return null;
  return <details><summary>Same-input proposals · saved strategy {decision.strategy}</summary>
    <Grid head={["Strategy","Proposal","Expected seconds","Cost in millionths","Evidence"]} rows={decision.alternatives.map(a=>[
      a.strategy, a.excluded?"Unavailable":a.host?a.host+" / "+a.pool:"No new placement",
      a.completion_seconds, a.currency && a.currency+" "+a.cost_micros, a.fallback || (a.host&&!a.currency?"Estimate missing":"—")
    ])}/>
    <p>Only equally ranked eligible routes compete. Pressure controls apply first. New strategies use server and pool IDs to settle equal scores.</p>
  </details>
}

function aggregate(jobs) {
  const groups=new Map();
  for(const j of jobs){
    const origins=j.rows.filter(e=>e.kind==="queued"&&e.confidence!=="inferred");
    for(const e of j.rows){
      if(!e.decision?.alternatives || e.source!=="stock-lane-planner" || e.confidence!=="controller")continue;
      const baseline=e.decision.alternatives.find(a=>a.strategy==="default");
      const wait=!j.conflicts.length && origins.length===1 && time(origins[0])<=time(e)?(time(e)-time(origins[0]))/1000:null;
      for(const a of e.decision.alternatives){
        const id=[e.synthetic?"Simulation":"Observed",j.repository,e.decision.policy_revision,a.strategy];
        const key=JSON.stringify(id);
        if(!groups.has(key)) groups.set(key,{id,cycles:new Set(),placed:0,displaced:new Set(),old:new Set(),unknown:0,waits:[],cost:0n,priced:0,currency:"",fallback:0,excluded:0});
        const g=groups.get(key);
        if(a.excluded||!baseline||baseline.excluded){g.excluded++;continue}
        g.cycles.add(e.occurred_at);
        if(a.fallback)g.fallback++;
        if(wait===null)g.unknown++;
        if(a.host){
          g.placed++;
          if(wait!==null)g.waits.push(wait);
          if(a.currency&&Number.isSafeInteger(a.cost_micros)){
            g.cost+=BigInt(a.cost_micros);
            g.currency=g.currency&&g.currency!==a.currency?"mixed":a.currency;
            g.priced++;
          }
        } else {
          if(baseline.host)g.displaced.add(j.job);
          if(wait>=1800)g.old.add(j.job);
        }
      }
    }
  }
  return Array.from(groups.values()).map(g=>[...g.id,g.placed+" / "+g.cycles.size,
    percentile(g.waits)?.toFixed(1),g.displaced.size,g.old.size,g.unknown,
    g.priced && g.currency!=="mixed"?g.currency+" "+g.cost.toString()+" ("+g.priced+"/"+g.placed+")":"—",g.fallback,g.excluded]);
}
export function PlacementShadows({jobs,Grid,partial}) {
  const rows=React.useMemo(()=>aggregate(jobs),[jobs]);
  if(!rows.length)return null;
  return <details><summary>Placement strategies by repository · shadow comparison</summary>
    <p>Loaded {partial?"partial ":""}history. Each round reuses the same demand and charges. Counts are proposals, including prepared transfers. A job can recur across rounds. No shadow run issues grants.</p>
    <p>Wait measures exact queue arrival to proposal. Displaced jobs had a default proposal and none under the alternative. Starvation risk counts distinct jobs without a new proposal after 30 minutes, including jobs with provisional coverage. Costs sum priced proposals in millionths. These measures do not predict completed jobs.</p>
    <Grid head={["Source","Repository","Revision","Strategy","Proposals / rounds","P95 wait s","Displaced","Starvation risk","Unknown waits","Cost (priced)","Fallback rows","Excluded rows"]} rows={rows}/>
  </details>
}

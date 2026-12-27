import React from "react";
import {OperatorConsole} from "./operator-console.jsx";
function Window({v,run}){
 const c=v.config,s=v.scope;
 return <>
  <h2>{c.mode} · {v.state}</h2>
  <p>Observation {v.observed_at} · refresh by {v.valid_until}</p>
  <p>{s.repository_id} · workflow {c.workflow} · {s.host} · pool {c.pool} · profile {s.size_profile}</p>
  <p>{c.zone} · weekdays {c.days.join(", ")} (Sunday is zero) · {c.schedule_minute==null?"learned quarter hour":"minute "+c.schedule_minute}</p>
  <p>{v.independent_runs} independent runs · {v.excluded} excluded · {v.matching_days} of {v.opportunities} matching days · {v.missed_or_missing} missed or missing · 95% range {v.confidence_percent.join("–")}%</p>
  <p>Peak {v.forecast||"unknown"} · lead {v.lead_seconds||"unknown"} seconds · window {v.start||"unknown"} to {v.stop||"unknown"}</p>
  <p>At most one unregistered original. Full charge per slot · {v.size.cpu_millis} mCPU · {v.size.ram_mib} MiB RAM · {v.size.disk_mib} MiB disk. State {v.active||"no active original reported"}.</p>
  <p>Latest decision {v.vote.action||"none"} · {v.vote.operation} {v.vote.until&&"through "+v.vote.until}</p>
  {v.review&&Date.parse(v.forecast)>Date.now()&&<button onClick={()=>run({action:"approve",binding:v.review})}>Approve this one window</button>}
  <button onClick={()=>run({action:"stop"})}>Stop predictive preparation</button>
  <p>Stopping only withdraws the request. An owner must verify cleanup before capacity returns. Fixed targets and stock idle have separate controls.</p>
  <h2>Recent evidence</h2>
  <p>{v.hits} workflow transfers · {v.other_transfers} other transfers · {v.misses} verified unused returns · {v.unused_slot_seconds} unused slot seconds</p>
  <p>Unused resource seconds · {v.unused_resource_seconds.cpu_millis} mCPU · {v.unused_resource_seconds.ram_mib} MiB RAM · {v.unused_resource_seconds.disk_mib} MiB disk</p>
  <p>Median startup · cold {v.cold_start_seconds??"unknown"} s · prepared {v.prepared_start_seconds??"unknown"} s · estimated saved {v.estimated_saved_seconds??"unknown"} s</p>
  <p>{v.overlapping_waits} competing waits · {v.overlap_seconds} s of possible displacement. Overlap alone cannot establish causality.</p>
 </>
}
export default function Prediction(){
 return <OperatorConsole title="Predictive preparation" path="prediction">{({view},run)=><Window v={view} run={run}/>}</OperatorConsole>
}

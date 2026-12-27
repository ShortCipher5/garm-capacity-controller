import React from "react";
import {OperatorConsole} from "./operator-console.jsx";

function Outbox({v,run}){
 return <>
  <p>Snapshot {v.observed_at}. Opening this view never sends a message. Only enabled channels with matching private approvals can dispatch. Check the latest incident or report before redelivery.</p>
  {v.problem&&<p role="alert">{v.problem} · inspect private outbox storage and worker status</p>}
  {v.channels?.map(c=><article key={c.id}>
   <h2>{c.id} · {c.channel}</h2>
   <p>{c.kind} · recipient group {c.recipient} · {c.ready?"Configured for dispatch":"Disabled or approval unavailable"} · last accepted {v.last_success?.[c.id]||"unknown"}</p>
   <details><summary>Local rehearsal and approval digest</summary>
    <p>Example payload · no contact with the destination</p>
    <pre>{JSON.stringify(c.preview,null,2)}</pre>
    <p>Compare the destination, credential reference, audience and revision in private configuration before approving {c.approval_digest}.</p>
   </details>
  </article>)||<p>No destinations configured</p>}
  <h2>Recent delivery decisions</h2>
  {v.rows?.slice().reverse().map(r=>{
   const end=["pending","sending"].includes(r.state)?v.observed_at:r.changed;
   const lag=Math.floor((Date.parse(end)-Date.parse(r.at))/1000);
   return <details key={r.key}>
    <summary>{r.destination} · {r.state} · {r.reason} · lag {lag<0?"unknown":lag+" s"} · {r.changed}</summary>
    <p>{r.key} · attempts {r.attempts} · next retry {r.next||"none"} · valid until {r.until}</p>
    <pre>{JSON.stringify(r.payload,null,2)}</pre>
    {r.operation&&<p>Reviewed by {r.reviewer} · {r.operation}</p>}
    {["unknown","failed"].includes(r.state)&&r.reviews<2&&Date.parse(r.until)>Date.now()&&
     <form onSubmit={e=>{e.preventDefault();run({key:r.key,changed:r.changed,accept_duplicate_risk:true})}}>
      <label><input type="checkbox" required/> I reviewed the destination and receipt. I accept that redelivery may duplicate a message.</label>
      <button>Queue reviewed redelivery</button>
     </form>}
   </details>
  })||<p>No retained decisions</p>}
 </>
}
export default function Delivery(){
 return <OperatorConsole path="delivery-control" title="Notification outbox">{({view},run)=><Outbox v={view} run={run}/>}</OperatorConsole>
}

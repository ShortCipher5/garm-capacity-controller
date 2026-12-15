import React,{useState} from "react";
import {downloadHistory} from "./comparisons.js";

const instant=t=>Number.isSafeInteger(t)&&t>0&&Number.isFinite(new Date(t).getTime());
const display=t=>instant(t)?new Date(t).toLocaleString():"Unknown";

export function IncidentReport({report}){
  const [active,setActive]=useState(true);
  const [minutes,setMinutes]=useState("0");
  const health=report.health;
  const generated=report.generated;
  const available=instant(health?.evaluated)&&generated>=health.evaluated&&generated-health.evaluated<=180000;
  const ready=typeof report.site==="string"&&/^[a-f0-9]{16}$/.test(report.site)&&generated<=Date.now()&&Date.now()-generated<900000;
  const list=report.incidents;
  const open=list.filter(i=>!i.closed);
  const actions=Array.isArray(report.transitions)?report.transitions.filter(t=>t&&Number.isSafeInteger(t.id)&&typeof t.kind==="string"&&instant(t.at)).slice(0,200):[];
  return <section>
    <h3>{open.length} unresolved · {list.length-open.length} recovered in report</h3>
    <p>Report generated {display(generated)}. {available?"Evaluation current at export":"Monitor stale or unavailable at export"}. Reload the report to check current health.</p>
    <p>Last successful overview {display(health?.success)} · last evaluation {display(health?.evaluated)} · last audit gap {display(health?.gap)}</p>
    <label><input type="checkbox" checked={active} onChange={e=>setActive(e.target.checked)}/> Unresolved only</label>
    <label>Local mute minutes <input type="number" min="0" max="1440" value={minutes} onChange={e=>setMinutes(e.target.value)}/></label>
    <p>Zero acknowledges without muting. Review the request and apply it through the authorized monitor CLI within 15 minutes of export. Reload after confirmation.</p>
    {(active?open:list).map(r=><details key={r.id}><summary>#{r.id} {r.scope} · {r.rule} · {r.severity} · {r.closed?"Recovered":"Unresolved"}</summary>
      <p>{r.action} · Opened {display(r.opened)} · last evidence {display(r.seen)} · {String(r.ack||"Unacknowledged")}
        {r.mute?" · mute until "+display(r.mute):""}</p>
      {!r.closed&&<button type="button" disabled={!ready||!/^\d{1,4}$/.test(minutes)||Number(minutes)>1440}
        onClick={()=>downloadHistory("incident-review.json",{site:report.site,generated,id:r.id,version:r.version,scope:r.scope,rule:r.rule,
          opened:r.opened,ack:r.ack,mute:r.mute,minutes:Number(minutes)})}>Export acknowledgement request</button>}
      {actions.filter(a=>a.id===r.id).map((a,i)=><p key={i}>{display(a.at)} · {a.kind} · {a.notify===1?"Local preview eligible":"Silent"}</p>)}
    </details>)}
    <details><summary>Native provisioning outcomes</summary>
      {Array.isArray(report.operations)&&report.operations.length?report.operations.slice(0,100).map((o,i)=>
        <p key={i}>{display(o?.at)} · audit {String(o?.sequence)} · {String(o?.result)}</p>):<p>No recorded native operation outcomes. Coverage is unknown.</p>}
    </details>
  </section>;
}

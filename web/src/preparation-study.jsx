import React,{useState} from "react";
import {preparationHours,preparationExample} from "./preparation-study.js";

export function PreparationStudy({events,jobs,asOf,Grid,partial,number}){
  const [cold,setCold]=useState("25"), [price,setPrice]=useState("0.2");
  const rows=React.useMemo(()=>preparationHours(events,jobs,asOf),[events,jobs,asOf]);
  return <details>
    <summary>Hourly preparation and displaced wait</summary>
    <p>Last 24 closed UTC hours. Exact arrivals establish demand time. An incomplete row may use first evidence instead.
      A cold sample measures creation to availability. Hits and misses require explicit receipts.
      Stock idle never contributes preparation hits. Blank intervals do not establish zero use.</p>
    <p>{partial?"Partial pages. ":""}No automatic recommendation from observed latency.
      Verify eligible lanes, idle coverage, competing placements and matched cold starts first.</p>
    <Grid head={["UTC hour","Repository / host / profile / revision","Evidence","Jobs","Hits / misses / returns","Cold samples / median s",
      "Standby s","Core h / RAM GiB h / disk GiB h"]}
      rows={rows.flatMap(row=>{
        const label=new Date(row.at).toISOString().slice(0,13).replace("T"," ");
        if(!row.rows.size)return [[label,"—",row.missing?"Outage":"No observations","—","—","—","—","—"]];
        return [...row.rows.values()].map(r=>[label,[r.repo||"?",r.profile||"?"].join(" / "),
          r.kind+(row.missing?" · outage":"")+(r.incomplete?" · incomplete":""),r.count||"—",
          r.kind==="Stock idle"?"—":[r.hits,r.misses,r.abandoned].join(" / "),
          r.cold.length?r.cold.length+" / "+number(r.median):"—",r.seconds||"—",
          r.seconds?r.usage.map(number).join(" / "):"—"]);
      })}/>
    <h4>Synthetic break-even comparison</h4>
    <p>One shared slot with 1 core, 2 GiB RAM and 10 GiB disk. The guarded lane belongs only to A.
      No registered stock idle. B arrives two seconds into each cycle and needs five seconds.
      A occupies ten seconds after startup. With preparation on, A takes its prepared original or the original
      is independently returned unused. No timeout releases anything.</p>
    <label>Assumed startup saved per hit (0–60 seconds)
      <input type="number" min="0" max="60" value={cold} onChange={e=>setCold(e.target.value)}/></label>
    <label>Assumed wait cost per standby second (0–100)
      <input type="number" min="0" max="100" step="0.1" value={price} onChange={e=>setPrice(e.target.value)}/></label>
    {[true,false].map(busy=>{
      const cases=[false,true].map(enabled=>preparationExample(busy,enabled,+cold,+price));
      const on=cases[1];
      if(!cold || !price || !on)return <p key={String(busy)}>Enter both assumptions within range.</p>;
      return <section key={String(busy)}>
        <h4>{busy?"Busy hour":"Quiet hour"}</h4>
        <Grid head={["Guarded slots","Hits / misses / unused","Charged idle s","Core / RAM GiB / disk GiB seconds",
          "A saved s","B extra wait s","Net wait benefit s"]} rows={cases.map((x,i)=>[
          i,[x.hits,x.misses,x.abandoned].join(" / "),x.charged,[x.charged,2*x.charged,10*x.charged].join(" / "),
          x.saved,x.displaced,number(x.net)])}/>
        <Grid head={["Cycle s","A arrives","A starts off → on","B starts off → on","Original with one slot prepared"]}
          rows={on.events.map((e,i)=>[e.offset,e.original,cases[0].events[i].aStart+" → "+e.aStart,
            cases[0].events[i].bStart+" → "+e.bStart,e.outcome])}/>
        <p>{on.threshold==null?"No hits. Keep zero.": "Break even at "+number(on.threshold)+
          " seconds saved per hit. "+(on.net>0?"Review the tradeoff with B.":"Keep zero under these assumptions.")}</p>
      </section>;
    })}
    <p>Zero remains the default. All figures above the break-even examples are historical observations.
      The examples have no policy controls and cannot establish installed benefit.</p>
  </details>;
}

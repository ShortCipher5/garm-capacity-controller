import React,{useState} from "react";
import {downloadJSON} from "./control.js";

function stats(s){
 if(!s)return "Unavailable";
 return <>{Object.entries(s.outcomes).map(([k,n])=>n+" "+k).join(", ")} · median / p95 {s.median_seconds??"—"} / {s.p95_seconds??"—"} s · {s.lower_bounds} lower bounds · {s.max_misses} max misses · {s.over_p95_target} over tail target · {s.protected} protected · {s.displaced} displaced · {s.cost_micros==null?"cost unknown":s.cost_micros+" µ"+s.currency}</>;
}
function placement(p){
 return <>{p.order&&"#"+p.order+" "}{p.state} {p.wait_seconds!=null&&p.wait_seconds+" s"} · {p.constraint} {[p.host,p.group,p.pool,p.profile].filter(Boolean).join(" / ")} {p.heavy&&" · heavy"} {p.protected&&" · protected"} {p.max_miss&&" · missed maximum"} {p.over_p95_target&&" · over tail target"} {p.cost_micros!=null&&" · "+p.cost_micros+" µ"+p.currency}</>;
}
export function Impact({v}){
 const [reverse,flip]=useState(false);
 if(!v)return <p>Comparison unavailable</p>;
 const a=reverse?"proposed":"current",b=reverse?"current":"proposed";
 return <section>
  <h3>{reverse?"Reverse":"Forward"} simulation · {v.source}</h3>
  <p>{v.coverage||"Coverage unknown"} · {v.rows.length} arrivals · {v.omitted} omitted · {v.retained_charges} retained charges · first change {v.first_change||"none observed"}</p>
  <p>Input {v.pin.input} · expires {v.pin.valid_until}</p>
  <p>Fixed charges, current route evidence and historical durations. Exact wait percentiles exclude lower bounds. Served counts measure replay throughput. No retirement or reservation is authorized. Changing the view does not change the apply direction.</p>
  <button onClick={()=>flip(!reverse)}>Show {reverse?"forward":"reverse"} effects</button>
  <button onClick={()=>downloadJSON("workload-impact",v)}>Export comparison</button>
  {Object.keys(v.current).map(k=><article key={k}>
   <h4>{k}</h4><p>{a} · {stats(v[a][k])}</p><p>{b} · {stats(v[b][k])}</p>
   {v.rows.filter(r=>r.repository===k).map(r=><details key={r.key}>
    <summary>{r.key} · {reverse?r.reverse:r.change} {r.lower_bound&&" · lower bound"}</summary>
    <p>{a} · {placement(r[a])}</p><p>{b} · {placement(r[b])}</p>
   </details>)}
  </article>)}
 </section>
}

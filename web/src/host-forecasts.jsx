import React,{useState} from "react";
import {useFreshReport} from "./fresh-report.jsx";

const n=x=>x==null?"unknown":x.toLocaleString(undefined,{maximumFractionDigits:2});
const when=t=>t?new Date(t*1000).toLocaleString():"unknown";
function Metric({name,m}){
 const free=m.Unit==="negative free inodes", show=x=>n(free?-x:x)+(free?" free inodes":" "+m.Unit);
 return <details>
 <summary>{name} · {m.Sample?show(m.Current):"no fresh observation"} · threshold {show(m.Threshold)}</summary>
 <p>{when(m.Sample)} · {m.Observations} recent readings</p>
 {!m.Forecasts?.length&&<p>No supported crossing estimate. Review the latest reading, gaps and changes of capacity.</p>}
 {m.Forecasts?.map(g=><article key={g.Model+g.Minutes}>
 <strong>{g.Model} · {g.Minutes} min</strong>
 <p>Projection {show(g.Estimate)} · range {show(g.Low)} to {show(g.High)} from {g.Samples} changes.</p>
 <p>{g.Crossing[0]?"Threshold in "+g.Crossing[0]+" to "+(g.Crossing[1]||"beyond "+g.Minutes)+" min":"No crossing in this range"} · origin {when(g.Origin)}</p>
 </article>)}
 {Object.entries(m.Accuracy||{}).map(([key,s])=><p key={key}>
 {key} · {s.Scored} scored · {s.Hits} hits · {s.Misses} misses · {s.FalseAlarms} false alarms · {s.Censored} censored · mean absolute error {s.Scored?n(s.AbsoluteError/s.Scored):"unknown"} · mean lead {s.Hits?n(s.LeadMinutes/s.Hits)+" min":"unknown"}{s.LastMiss?" · last miss "+when(s.LastMiss):""}
 </p>)}
 </details>
}
export function HostForecasts({read,scope}){
 const [v,error,refresh]=useFreshReport(read,"host-forecasts",scope);
 const [id,pick]=useState("");
 return <section className="card" id="host-forecasts">
 <h2>Host forecasts</h2>
 <button onClick={refresh}>Refresh</button>
 {!v?<p role="status">{error?"Current report unavailable. Check scheduled reports and host observations.":"Reading forecasts…"}</p>:<>
 <p>{v.warnings} sustained warnings · {v.abstentions} hosts without supported projections · {v.hosts?.length||0} total. Published {v.observed_at} · refresh by {v.valid_until}.</p>
 <p>Recent slopes and same-hour weekly changes give a range of scenarios. These estimates do not grant capacity. Accuracy covers completed prediction windows, including misses before resets.</p>
 <label>Host<select value={id} onChange={e=>pick(e.target.value)}><option value="">All hosts</option>{v.hosts?.map(h=><option key={h.Host}>{h.Host}</option>)}</select></label>
 {v.hosts?.filter(h=>!id||h.Host===id||v.hosts.find(r=>r.Host===id)?.Peers?.includes(h.Host)).map(h=><article key={h.Host}>
 <h3>{h.Host} · {h.Warning?"Sustained warning":h.Status}</h3>
 <p>Leading signal {h.Leader||"unknown"} · {h.Advice}</p>
 <p>Comparable peers {h.Peers?.join(", ")||"none with matching hardware, limits and profile mix"}</p>
 <p>Managed runner CPU {n(h.ManagedCPU)} mCPU · other tenants and host overhead combined {n(h.OtherCPU)} mCPU. Missing counters are unassigned.</p>
 {Object.entries(h.Values).map(([key,m])=><Metric key={key} name={key} m={m}/>)}
 </article>)}
 </>}
 </section>
}

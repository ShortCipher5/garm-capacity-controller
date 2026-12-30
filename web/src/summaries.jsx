import React from "react";
import {WeeklyService} from "./weekly-service.jsx";
import {ScopedReport} from "./scoped-report.jsx";

const ratio=(n,d)=>d?n+" / "+d+" ("+(100*n/d).toFixed(1)+"%)":"unavailable";
const known=x=>x??"unavailable";
function Edition({x,preview=false}){
 const f=x.Facts;
 return <details>
 <summary>{x.Key} · {preview?"preview":x.Published} {x.Replaces&&"· correction"}</summary>
 <p>{f.From} up to {f.End} · {f.Hours} of {f.Expected} hourly samples, {f.Partial} partial</p>
 <p>{f.Completed} observed completions · failed {ratio(f.Failures,f.Completed)} · repeated attempts {ratio(f.Retries,f.Attempts)}</p>
 <p>Queue p95 in seconds {known(f.P95)} from {f.WaitSamples} waits · breaches {ratio(f.Breaches,f.Targets)}</p>
 <WeeklyService review={f.Service}/>
 <p>Sampled utilisation {f.Utilization==null?"unavailable":f.Utilization.toFixed(1)+"%"} · last charged slots {known(f.Outstanding)}</p>
 {x.Key.startsWith("fleet/")&&<p>Incidents opened {known(f.Opened)} · recovered {known(f.Recovered)} · trust exceptions within 14 days {known(f.Trust)}</p>}
 {x.Key.includes("/monthly/")&&<p>Cost {f.Micros==null?"unavailable":(f.Micros/1e6)+" "+f.Currency} · {f.CostRevision}</p>}
 <p>Change from preceding period {x.Changes?Object.entries(x.Changes).map(([k,n])=>k+" "+(n>0?"+":"")+n).join(" · "):"unavailable without comparable coverage"}</p>
 <ul>{[...(f.Missing||[]),...f.Actions].map(s=><li key={s}>{s}</li>)}</ul>
 <p>Evidence {f.Evidence.map(k=><a key={k} href={"/#"+k} target="_blank" rel="noreferrer">{k} </a>)}</p>
 <p>Revision {x.Revision} {x.Replaces&&" supersedes "+x.Replaces}</p>
 </details>
}
export default function Summaries(){
 return <ScopedReport path="summaries" title="Scheduled summaries">{v=><>
 <p>Last attempt {v.last_run}. {v.last_error&&"Historical only · "+v.last_error}</p>
 {v.schedules?.map(s=><article key={s.Scope+s.Period}><h2>{s.Scope} · {s.Period}</h2>
 <p>{s.Mode} · {s.Zone} {s.Mode!=="cancelled"&&"· next "+s.Next} {s.Audience}</p>
 {s.Review&&<p>Schedule review <code>{s.Review}</code></p>}
 {s.Preview&&<Edition x={s.Preview} preview/>}</article>)}
 <h2>Publication log</h2>
 {v.history?.length?[...v.history].sort((a,b)=>Date.parse(b.Published)-Date.parse(a.Published)).map(x=><Edition key={x.Revision} x={x}/>):<p>No visible editions yet.</p>}
 </>}</ScopedReport>
}

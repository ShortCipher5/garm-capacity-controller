import React,{useState} from "react";
import {OperatorConsole} from "./operator-console.jsx";

function History({v,owners,run}){
 const s=v.State;
 const [policy,set]=useState(s.Policy),[review,confirm]=useState(null);
 function field(key,value){set({...policy,[key]:value});confirm(null)}
 async function preview(action){
  const q={action,cutoff:new Date().toISOString().slice(0,10),policy};
  const r=await run(q);
  if(r?.view.Review)confirm({...q,review:r.view.Review});
 }
 const changed=v.Classes.reduce((sum,x)=>sum+x.Eligible,0);
 return <>
 <h2>History in custody</h2>
 <p>{s.Status} · {s.Batches} batches · {s.Removed} source rows rolled up · {s.Failures} failures {s.Failure} · free space {Math.floor(v.FreeBytes/1048576)} MiB</p>
 <p>Last success {s.LastSuccess.startsWith("0001")?"none":s.LastSuccess} · operation {s.Operation||"collector"}</p>
 <p>Aggregate sums use CPU millicores and RAM and disk MiB. Divide by N for observed means. No sample means unknown. Rollups lose timing and tails. Forecasts still require fresh detailed inputs.</p>
 <table><caption>As of {v.Cutoff} UTC · {changed} eligible before new rollups</caption>
 <thead><tr>{["Class","Rows","Est. bytes","Older than","Pinned","Eligible","Est. bytes affected","Affected range"].map(x=><th key={x}>{x}</th>)}</tr></thead>
 <tbody>{v.Classes.map(x=><tr key={x.Class}><th>{x.Class}</th><td>{x.Count}</td><td>{x.Bytes}</td><td>{x.Cutoff||"protected"}</td><td>{x.Pinned}</td><td>{x.Eligible}</td><td>{x.EstimatedBytes}</td><td>{x.First&&x.First+" – "+x.Last}</td></tr>)}</tbody></table>
 <details><summary>Recent aggregates and sealed cutoffs</summary><pre>{JSON.stringify([s.Watermark,v.Recent],null,2)}</pre></details>
 <details><summary>Protected classes and independently retained evidence</summary><pre>{JSON.stringify(owners,null,2)}</pre></details>
 <h2>Retention policy</h2>
 <p>Minimum 7 days raw, 90 days hourly, 4 months terminal summaries and 12 months daily. A UTC investigation pin includes its first date and excludes its end. It covers managed classes only. Starting a plan takes over from automatic expiry and replaces prior pins. Cancellation stops future batches.</p>
 {Object.entries(policy).map(([k,x])=><label key={k}>{k}<input type={typeof x==="number"?"number":"date"} value={x} onChange={e=>field(k,typeof x==="number"?Number(e.target.value):e.target.value)}/></label>)}
 <button onClick={()=>preview("start")}>Preview new policy</button>
 {["running","paused"].includes(s.Status)&&<>
 <button onClick={()=>preview("batch")}>Preview next batch with saved policy</button>
 <button onClick={()=>preview("cancel")}>Review cancellation</button></>}
 {review&&review.review===v.Review&&<article>
 <h3>Confirm {review.action}</h3><pre>{JSON.stringify(v.Proposed,null,2)}</pre>
 <p>{review.action==="batch"?"Up to 256 eligible rows from the first eligible class will be rolled up. A final empty batch marks completion.":"No rows will be deleted."}</p>
 <button onClick={async()=>{confirm(null);await run(review)}}>Approve {review.action}</button>
 </article>}
 </>
}
export default function Retention(){
 return <OperatorConsole path="retention" title="Storage and retention">{({view,owners},run)=><History key={view.State.Operation} v={view} owners={owners} run={run}/>}</OperatorConsole>
}

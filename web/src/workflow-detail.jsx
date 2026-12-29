import React from "react";
import {ScopedReport} from "./scoped-report.jsx";

const number=n=>n.toLocaleString(undefined,{maximumFractionDigits:6});
const rate=(n,d)=>n+" / "+d+(d?" ("+number(100*n/d)+"%)":" · unknown");
function Stats({s}){
 return <>
 <p>{s.distinct_runs} independent runs · {s.attempts} attempts · {s.jobs} jobs. Success among known non-cancelled results {rate(s.success,s.success+s.failure)} · retry attempts {rate(s.retries,s.attempts)}.</p>
 <p>{s.failure} unsuccessful · {s.cancelled} cancelled · {s.incomplete} active · {s.missing} unmatched. Failed or retried runner time {number(s.failed_or_retry_charged_seconds)} s · {s.unknown_failed_or_retry_charges} missing charges.</p>
 <table><thead><tr><th>Metric</th><th>Observed</th><th>Median</th><th>p95</th></tr></thead>
 <tbody>{[...new Set(["queue_s","provisioning_s","registration_s","setup_s","execution_s","cleanup_s","cpu_peak_mcpu","sampled_ram_mib","sampled_disk_mib",...Object.keys(s.stages)])].map(k=>{
 const x=s.stages[k];return <tr key={k}><th>{k.replaceAll("_"," ")}</th><td>{x?.count||0} / {s.jobs}</td><td>{x?number(x.median):"unknown"}</td><td>{x?number(x.p95):"unknown"}</td></tr>
 })}</tbody></table></>
}
function Workflow({v,role}){
 return <>
 <p>{v.coverage} · {v.filter.from} to {v.filter.until}. Cost {v.currency?"estimated in "+v.currency+" at current slot rates":"unavailable"}.</p>
 <Stats s={v.summary}/>
 <h2>Matched workload comparisons</h2>
 <p>Workload keys require the same source, repository, workflow definition and revision, logical job, matrix leg and historical group. Only distinct successful initial runs contribute. Missing identities, retries and failures remain in the table above.</p>
 <details><summary>Workload mix · first and second half of selected time range</summary><pre>{JSON.stringify(v.first_and_second_half,null,2)}</pre></details>
 <p>Baseline v1 compares up to six runs per cohort. Each of the latest three observations must exceed the prior median by both 20% and one second to flag a regression. Differences between hosts or sizes cannot establish cause.</p>
 {v.omitted_comparisons>0&&<p>{v.omitted_comparisons} comparisons omitted. Narrow your workflow filters.</p>}
 {!v.comparisons?.length&&<p>No matched comparisons. Check archive coverage and identity exclusions.</p>}
 {v.comparisons?.map(x=><article key={x.workload+x.route+x.reference_route}>
 <h3>{x.reference_route} → {x.route}</h3>
 <p>{x.workload} · {x.finding} {x.sustained_regressions?.length>0&&<strong> · Sustained regression in {x.sustained_regressions.join(", ")}</strong>}</p>
 <details><summary>Compare distributions · baseline {x.baseline_id.slice(0,12)}</summary><h4>Baseline</h4><Stats s={x.baseline}/><h4>Recent</h4><Stats s={x.recent}/></details>
 <p>Contributing jobs {x.contributors.map(k=><button key={k} onClick={()=>{const el=document.getElementById(k);if(el){if(el instanceof HTMLDetailsElement)el.open=true;el.focus();el.scrollIntoView()}}}>{k.slice(0,8)}</button>)}</p>
 </article>)}
 <h2>Execution evidence</h2>
 <p>Queue ends at reservation. Setup continues to execution start and can include provisioning and registration. Do not add overlapping intervals. Times use seconds. Sampled peaks can miss spikes.</p>
 {v.rows.map(x=><details id={x.anchor} tabIndex={-1} key={x.anchor}>
 <summary>{x.identity.source} · {x.identity.repo} · workflow {x.identity.workflow} · run {x.identity.run} · attempt {x.identity.attempt} · job {x.identity.job} · {x.outcome}</summary>
 <p>{x.started_or_observed} · {x.host||"host unknown"} · {x.profile} @ {x.revision} · {x.excluded||x.workload}</p>
 {x.profile_review&&<p>{role==="fleet_operator"?<a href="/#sizing" target="_blank" rel="noreferrer">Review an eligible alternative through profile trials</a>:"Ask the fleet operator to compare the approved alternate profile for this workflow."}</p>}
 <pre>{JSON.stringify(x.metrics,null,2)}</pre>
 </details>)}
 </>
}
export default function Detail(){
 const query=new URLSearchParams(location.hash.split("?")[1]);
 return <ScopedReport path="workflow-detail" title="Workflow performance" filters={<>{["source","repository","workflow","host","revision","from","until"].map(k=><label key={k}>{k==="revision"?"Profile revision":k}{["from","until"].includes(k)?" (UTC RFC 3339)":""}<input name={k} maxLength={256} defaultValue={query.get(k)||""}/></label>)}</>}>
 {(v,role)=><Workflow v={v} role={role}/>}
 </ScopedReport>
}

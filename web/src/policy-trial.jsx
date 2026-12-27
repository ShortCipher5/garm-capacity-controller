import React from "react";
import {OperatorConsole} from "./operator-console.jsx";

function Period({title,s}) {
 if(!s?.by_repository)return null;
 return <section><h3>{title} · {s.window_seconds} s ending {s.at}</h3>
 {Object.entries(s.by_repository).map(([id,x])=><article key={id}>
 <strong>{id}</strong>
 <p>{x.completed} completed · {x.failed} failed · p95 {x.completed?x.p95_seconds+" s":"unknown"} · longest {x.completed?x.maximum_seconds+" s":"unknown"} · active queue up to {x.oldest_queued_seconds} s</p>
 <details><summary>Matched work</summary><p>{x.workload?.join(", ")}</p><p>{x.job_keys?.join(" · ")}</p></details></article>)}
 </section>
}
function Review({v,run}){
 const t=v.latest, active=t.status==="monitoring",pending=t.status==="review_required",r=v.rules;
 return <>
 <p>{r?.mode||"Withdrawal only"} · one hour · one field · future placements only. Permanent adoption requires a separate <a href="/#fleet-document" target="_blank" rel="noreferrer">policy review</a>.</p>
 {r&&<details><summary>Authorization and limits</summary><pre>{JSON.stringify(r,null,2)}</pre></details>}
 <p role="status">{v.guard||"Evidence valid until "+v.valid_until}</p>
 {t.approval&&<section>
 <h2>{t.status} · {t.reason}</h2>
 <p>{t.owned.scope} · {t.owned.field} from {t.owned.before||"default"} to {t.owned.after}. {t.risk}</p>
 <p>Approved {t.started} · {t.stopped?"stopped "+t.stopped:"ends "+t.ends} · revision {t.policy_revision}</p>
 <p>Approval {t.approval} · latest operation {t.operation}</p>
 {active&&<button onClick={()=>run({action:"stop",approval:t.approval})}>Stop now</button>}
 {pending&&<article><h3>Withdrawal needs review</h3><p>Compare the original field with the current permanent policy before acknowledging. Acknowledgement retains intervening edits.</p>
 <p>Current value {v.comparison.before||"default or unavailable"} · current binding {v.binding}</p>
 <button onClick={()=>run({action:"acknowledge",approval:t.approval,review:v.binding})}>I verified the current policy · acknowledge withdrawal</button></article>}
 <p>Predicted target p95 gains · {t.p95_gain_seconds.join(" / ")} s</p>
 <Period title="Approved baseline" s={t.baseline}/><Period title="Holdout" s={t.holdout}/>
 <Period title="Observed during trial" s={active?v.actual:t.actual}/>
 <details><summary>Pressure and remaining fleet budget</summary><pre>{JSON.stringify((active?v.actual:t.actual),null,2)}</pre></details></section>}
 {!active&&!pending&&<>
 <Period title="Baseline" s={v.baseline}/><Period title="Holdout" s={v.holdout}/>
 {v.candidates?.map(x=><article key={x.owned.field}>
 <h3>{x.owned.scope} · {x.owned.field} · {x.owned.before||"default"} → {x.owned.after}</h3>
 {x.periods?.map((p,i)=><div key={i}><p>{i?"Holdout":"Baseline"} · predicted p95 gain {p.gain_seconds} s · {p.displaced?.length||0} displaced. {p.risk}</p>
 <pre>{JSON.stringify(p.p95_gain_by_repository,null,2)}</pre></div>)}
 {x.withheld&&<p>Withheld · {x.withheld}</p>}
 {x.review&&<button disabled={Date.now()>=Date.parse(v.valid_until)} onClick={()=>run({action:"approve",review:x.review})}>Approve this change for one hour</button>}</article>)}
 </>}
 </>
}
export default function Trial(){
 return <OperatorConsole title="Supervised policy trial" path="policy-trial">{({view},run)=><Review v={view} run={run}/>}</OperatorConsole>
}

import React from "react";
import {QuotaComparison} from "./service-replay.jsx";
import {Residency} from "./residency.jsx";
import {ScopedReport} from "./scoped-report.jsx";
const cost=x=>x==null?"unknown":(x/1e6).toLocaleString(undefined,{maximumFractionDigits:6});
function Month({v}){
 return <>
 <p>{v.Start} through {v.Through} · {v.Currency} · occupied slot-hours</p>
 <p>Coverage begins {v.CoverageStart}. {v.Unknown} unknown price or reserve segments. Totals cover priced intervals only.</p>
 <Residency report={v}/>
 <QuotaComparison/>
 <h2>{cost(v.Spent)} recorded · {cost(v.Reserved)} remaining exposure</h2>
 <p>{v.SuccessfulRuns} successful observed runs · cost per success {cost(v.PerSuccess)} · first half {cost(v.PriorHalf)} · second half {cost(v.RecentHalf)}</p>
 <p>Month-end range {v.Projection?v.Projection.map(cost).join(" to "):"unknown · needs full priced coverage and at least a day"}. Line rounding difference {v.RoundingResidual} micros.</p>
 {v.Budgets?.map(x=><article key={x.Scope}><strong>{x.Scope} · {x.Warning?"Review threshold or missing evidence":"Below warning threshold"}</strong>
 <p>{cost(x.Spent)} of {cost(x.Limit)} · {cost(x.Remaining)} remaining before {cost(x.Reserved)} open exposure</p></article>)}
 <p>Each line is charged once. Repository and group budgets are overlapping views. Open exposure assumes occupied slots remain through month end.</p>
 <table><thead><tr><th>Host</th><th>Repository / group</th><th>Workflow</th><th>Phase</th><th>Slot hours</th><th>Price version</th><th>{v.Currency}</th></tr></thead>
 <tbody>{v.Lines?.map((x,i)=><tr key={i}><td>{x.Host}</td><td>{x.Repository||"unassigned"} / {x.Group||"unassigned"}</td><td>{x.Workflow||"unknown"}</td><td>{x.Phase}</td><td>{(x.SlotMillis/3600000).toFixed(5)}</td><td>{x.RateVersion.slice(0,10)}</td><td>{cost(x.Micros)}</td></tr>)}</tbody></table>
 <details><summary>Price history and corrections</summary><pre>{JSON.stringify(v.History,null,2)}</pre></details>
 <p>Report revision {v.Revision}. A late verified outcome can restate an earlier month. Download again for current figures.</p>
 </>
}
export default function Chargeback(){
 return <ScopedReport path="chargeback" title="Monthly chargeback" filters={<label>Billing month · blank for current<input type="month" name="month"/></label>}>{v=><Month v={v}/>}</ScopedReport>
}

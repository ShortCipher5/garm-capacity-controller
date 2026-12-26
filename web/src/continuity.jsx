import {InvestmentStudy} from "./investment-study.jsx";
import {SchedulingStudy} from "./scheduling-study.jsx";
import {SiteLoss} from "./site-loss.jsx";
import {Shift} from "./shift.jsx";
import {IncidentReport} from "./incident-report.jsx";
import {PoolHandoff} from "./handoff.jsx";
import {RolloutReview} from "./rollout-review.jsx";
import React,{useState} from "react";
import {checks,changes,redactedReadiness,compareInventory} from "./continuity.js";
import {downloadHistory} from "./comparisons.js";
import {digest} from "./operator-preferences.js";

export function Continuity({activity,interrupted,handoff,readSummary,data,hosts,summary,scopes}){
  const [baseline,setBaseline]=useState([]);
  const [copy,setCopy]=useState(null);
  const [issue,setIssue]=useState("");
  const aliases=React.useRef(new Map());
  const [previous,setPrevious]=useState([]);
  const lastRead=React.useRef(null);
  const current=React.useMemo(()=>checks(data,hosts,summary,scopes,interrupted),
    [data,hosts,summary,scopes,interrupted]);
  React.useEffect(()=>{
    const last=lastRead.current;
    if(last && last.snapshot===data && last.summary===summary && last.scopes===scopes &&
       last.interrupted===interrupted) return;
    if(last) setPrevious(last.rows);
    lastRead.current={snapshot:data,summary,scopes,interrupted,rows:changes(last?.rows||[],current)};
  },[data,summary,scopes,interrupted,current]);
  const reference=new Map(baseline.map(r=>[r.key,r]));
  for(const r of previous) if(!reference.has(r.key)) reference.set(r.key,r);
  const report=changes([...reference.values()],current);
  const [incidents,setIncidents]=useState(null);
  const lanes=data.fleet_summary?.recent_lanes;
  const available=!interrupted && Boolean(data.fleet_console) && Array.isArray(lanes);
  async function exportCopy(){
    if(!available)return;
    const {keys,versions}=await laneEvidence(lanes);
    downloadHistory("recovery-inventory.json",{format:2,at:data.observed_at,revision:data.policy_revision,
      charged:data.global.allocated.runners,keys,versions});
  }
  async function load(file,kind){
    setIssue("");
    if(kind==="monitor")setIncidents(null);else if(kind==="copy")setCopy(null);
    try{
      if(!file||file.size>2000000)throw Error();
      const value=JSON.parse(await file.text());
      if(kind==="monitor"){
        if(!Number.isSafeInteger(value.generated)||!Array.isArray(value.incidents)||value.incidents.length>5000||
          value.incidents.some(r=>!Number.isSafeInteger(r?.id)||!Number.isSafeInteger(r.opened)||!Number.isSafeInteger(r.seen)||
            !["scope","rule","severity","action"].every(k=>typeof r[k]==="string")))throw Error();
        setIncidents(value);
      }else{
        if(![1,2].includes(value.format)||typeof value.at!=="string"||!Number.isFinite(Date.parse(value.at))||
           (value.format===2&&(!Array.isArray(value.versions)||value.versions.length!==value.keys?.length||
             !value.versions.every(v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v))))||!Number.isSafeInteger(value.charged)||value.charged<0||
           !(value.keys===null||Array.isArray(value.keys)&&value.keys.length<=20&&new Set(value.keys).size===value.keys.length&&value.keys.every(k=>typeof k==="string"&&/^[a-f0-9]{64}$/.test(k))))throw Error();
        setCopy(value);
      }
    }catch{setIssue("Invalid report. Select a bounded JSON export from the matching site.");}
  }
  return <section id="continuity" className="daily-card">
    <h2>Readiness and continuity</h2>
    <Shift interrupted={interrupted} activity={activity} data={data} summary={summary}/>
    <PoolHandoff handoff={handoff} readSummary={readSummary} data={data} summary={summary} scopes={scopes}/>
    <details><summary>Review independent prerequisites</summary>
      <p>Observations describe this console only. External evidence stays with the site reviewer. Capture a baseline here before refreshing the overview and scopes.</p>
      <button className="quiet" onClick={()=>setBaseline(report)}>Remember comparison in this tab</button>
      {baseline.length>0&&<button className="quiet" onClick={()=>setBaseline([])}>Compare with previous snapshot</button>}
      <button className="quiet" onClick={()=>downloadHistory("readiness.json",redactedReadiness(report,aliases.current))}>Export redacted checks</button>
      <p role="status">{report.filter(r=>r.state==="blocked").length} blocked · {report.filter(r=>["dependent","unconfirmed"].includes(r.state)).length} waiting on evidence. Review external requirements separately. These checks cannot authorize a launch.</p>
      <div className="table-wrap"><table><thead><tr><th>Scope</th><th>Status and last observation</th><th>Change</th><th>Owner and next check</th></tr></thead><tbody>
        {report.map(r=><tr key={r.key}><th scope="row">{r.scope}<small>{r.identity}</small></th>
          <td>{r.state}<small>{r.reason}</small><small>{r.at||"No observation time"}</small></td>
          <td>{r.change}</td><td>{r.owner} · {r.next}</td></tr>)}</tbody></table></div>
    </details>
    <details><summary>Disabled recovery copy review</summary>
      <p>Export inventory while obtaining a consistent backup. Compare its companion report here after verifying site identity offline. This report is unsigned, covers only recent operations and cannot establish database integrity, fencing or permission to resume.</p>
      <p>Use <code>capacity-ledger compare-recovery</code> offline for the restored SQLite snapshot, later archive, retained charges and oldest unresolved event. Never upload databases. Keep the restore disabled under #53.</p>
      <button className="quiet" disabled={!available} onClick={exportCopy}>Export inventory reference</button>
      <label>Compare earlier inventory <input type="file" accept=".json" onChange={e=>load(e.target.files[0],"copy")}/></label>
      {copy&&<><p>Earlier {copy.at} · {copy.charged} charged. Last console snapshot {data.observed_at} · {data.global.allocated.runners} charged.
        {copy.revision!==data.policy_revision&&" Policy changed or site differs."} {available?"Verify current writer identity.":"Current writer status unknown."}</p>
        <CopyReview key={copy.at+data.observed_at} lanes={available && Date.parse(data.observed_at)>Date.parse(copy.at)?lanes:null} copy={copy}/></>}
    </details>
    <RolloutReview/>
    <SiteLoss/>
    <SchedulingStudy/>
    <InvestmentStudy/>
    <details id="incident-history"><summary>Local incident journal</summary>
      <p>Load the private monitor report for this site. The report is historical. Acknowledgement and temporary mute use the local monitor CLI. No external delivery.</p>
      <label>Monitor report <input type="file" accept=".json" onChange={e=>load(e.target.files[0],"monitor")}/></label>
      {incidents&&<IncidentReport key={incidents.generated} report={incidents}/>}
    </details>
    {issue&&<p role="alert">{issue}</p>}
  </section>;
}

async function laneEvidence(lanes){
  const keys=await Promise.all(lanes.map(l=>digest([l.request_key])));
  const versions=await Promise.all(lanes.map(l=>digest([l.host,l.pool,l.job_id,l.workflow_id,
    l.reservation_operation,l.observed_stage,l.original_sha256,l.runner_id,l.stock_request_key,l.size,l.state,l.release])));
  return {keys,versions};
}

function CopyReview({lanes,copy}){
  const [missing,setMissing]=useState(null);
  React.useEffect(()=>{
    let current=true;
    if(copy.keys&&lanes)laneEvidence(lanes).then(({keys,versions})=>{
      const common=keys.filter(k=>copy.keys.includes(k));
      const changed=common.filter(k=>copy.format===2 && copy.versions[copy.keys.indexOf(k)]!==versions[keys.indexOf(k)]);
      if(current)setMissing({...compareInventory(copy.keys,keys),changed,unverified:common.filter(k=>!changed.includes(k)),lanes,copy});
    }).catch(()=>{if(current)setMissing(null);});
    return ()=>{current=false;};
  },[lanes,copy]);
  if(!missing||missing.lanes!==lanes||missing.copy!==copy)return <p>Operation comparison unavailable. Require a newer uninterrupted writer observation. Verify the current writer independently. Keep restore disabled.</p>;
  return <div>
    <p>{missing.onlyCurrent.length} recent operations absent from earlier inventory · {missing.onlyCopy.length} earlier operations absent from current window</p>
    {missing.onlyCurrent.map(k=><p key={k}>Writer reviewer · newer or different original · <code>{k}</code></p>)}
    {missing.onlyCopy.map(k=><p key={k}>Recovery reviewer · retained original outside current window · <code>{k}</code></p>)}
    {missing.changed.map(k=><p key={k}>Writer reviewer · changed operation, charge or release evidence · <code>{k}</code></p>)}
    {missing.unverified.map(k=><p key={k}>Host reviewer · matching request, physical outcome unverified · <code>{k}</code></p>)}
    <p>These are request fingerprints. Even matching requests can have different charges or release states. Compare original receipts independently. Keep restore disabled.</p>
  </div>;
}

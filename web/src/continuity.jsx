import {IncidentReport} from "./incident-report.jsx";
import {PoolHandoff} from "./handoff.jsx";
import {PrivatePlan} from "./private-plan.jsx";
import React,{useState} from "react";
import {checks,changes,redactedReadiness,compareInventory,rolloutStatus} from "./continuity.js";
import {downloadHistory} from "./comparisons.js";
import {digest} from "./operator-preferences.js";

export function Continuity({interrupted,handoff,readSummary,data,hosts,summary,scopes}){
  const [baseline,setBaseline]=useState([]);
  const [copy,setCopy]=useState(null);
  const [issue,setIssue]=useState("");
  const [board,setBoard]=useState([]);
  function mergeBoard(value){
        setBoard(old=>[...new Map([...old,...value].map(v=>[JSON.stringify(Object.keys(v).sort().map(k=>v[k])),v])).values()]);
  }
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
  async function exportCopy(){
    const keys=await Promise.all((lanes||[]).map(l=>digest([l.request_key])));
    downloadHistory("recovery-inventory.json",{format:1,at:data.observed_at,revision:data.policy_revision,
      charged:data.global.allocated.runners,keys:Array.isArray(lanes)?keys:null});
  }
  async function load(file,kind){
    setIssue("");
    if(kind==="monitor")setIncidents(null);else if(kind==="copy")setCopy(null);
    try{
      if(!file||file.size>2000000)throw Error();
      const value=JSON.parse(await file.text());
      if(kind==="rollout"){
        if(!Array.isArray(value)||value.length>200||value.some(r=>!r||Object.keys(r).length!==7||
          !["Site alias","Release","Topology","Reviewer"].every(k=>typeof r[k]==="string"&&r[k].trim()&&r[k].length<=60)||
          !["DIR","ZFS"].includes(r.backend)||!["Fixed","On demand","Concurrent"].includes(r.mode)||
          !/^\d{4}-\d{2}-\d{2}$/.test(r.date)||new Date(r.date).toISOString().slice(0,10)!==r.date))throw Error();
        mergeBoard(value);
      }else if(kind==="monitor"){
        if(!Number.isSafeInteger(value.generated)||!Array.isArray(value.incidents)||value.incidents.length>5000||
          value.incidents.some(r=>!Number.isSafeInteger(r?.id)||!Number.isSafeInteger(r.opened)||!Number.isSafeInteger(r.seen)||
            !["scope","rule","severity","action"].every(k=>typeof r[k]==="string")))throw Error();
        setIncidents(value);
      }else{
        if(value.format!==1||!Number.isFinite(Date.parse(value.at))||!Number.isSafeInteger(value.charged)||value.charged<0||
           !(value.keys===null||Array.isArray(value.keys)&&value.keys.length<=20&&new Set(value.keys).size===value.keys.length&&value.keys.every(k=>typeof k==="string"&&/^[a-f0-9]{64}$/.test(k))))throw Error();
        setCopy(value);
      }
    }catch{setIssue("Invalid report. Select a bounded JSON export from the matching site.");}
  }
  return <section id="continuity" className="daily-card">
    <h2>Readiness and continuity</h2>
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
      <button className="quiet" onClick={exportCopy}>Export inventory reference</button>
      <label>Compare earlier inventory <input type="file" accept=".json" onChange={e=>load(e.target.files[0],"copy")}/></label>
      {copy&&<><p>Earlier {copy.at} · {copy.charged} charged. Current snapshot {data.observed_at} · {data.global.allocated.runners} charged.
        {copy.revision!==data.policy_revision&&" Policy changed or site differs."} {data.fleet_console?"Verify current writer identity.":"Current writer status unknown."}</p>
        <CopyReview key={copy.at+data.observed_at} lanes={data.fleet_console?lanes:null} copy={copy}/></>}
    </details>
    <details><summary>Site rollout record · DIR and ZFS</summary>
      <p>DIR awaits #948. ZFS awaits #892. A different release or topology requires separate review. Owner approval remains under #53. Keep aliases non-sensitive.</p>
      <form onSubmit={e=>{
        e.preventDefault();
        const entry=Object.fromEntries(new FormData(e.currentTarget));
        mergeBoard([entry]);
      }}>
        {["Site alias","Release","Topology","Reviewer"].map(n=><label key={n}>{n}<input name={n} required maxLength={60}/></label>)}
        <label>Backend <select name="backend"><option>DIR</option><option>ZFS</option></select></label>
        <label>Mode <select name="mode"><option>Fixed</option><option>On demand</option><option>Concurrent</option></select></label>
        <label>Evidence date <input type="date" required name="date"/></label>
        <button className="quiet">Add historical record</button>
      </form>
      <PrivatePlan kind="rollout" selection={board} onResume={items=>{mergeBoard(items);return "Prior candidates loaded for review only."}}/>
      {board.map((b,i)=><p key={i}>{Object.values(b).join(" · ")} · {rolloutStatus(board,b)}</p>)}
      <label>Merge private rollout notes <input type="file" accept=".json" onChange={e=>load(e.target.files[0],"rollout")}/></label>
      <button className="quiet" disabled={!board.length} onClick={()=>downloadHistory("rollout-review.json",board)}>Export rollout notes</button>
    </details>
    <details id="incident-history"><summary>Local incident journal</summary>
      <p>Load the private monitor report for this site. The report is historical. Acknowledgement and temporary mute use the local monitor CLI. No external delivery.</p>
      <label>Monitor report <input type="file" accept=".json" onChange={e=>load(e.target.files[0],"monitor")}/></label>
      {incidents&&<IncidentReport key={incidents.generated} report={incidents}/>}
    </details>
    {issue&&<p role="alert">{issue}</p>}
  </section>;
}

function CopyReview({lanes,copy}){
  const [missing,setMissing]=useState(null);
  React.useEffect(()=>{
    let current=true;
    if(copy.keys&&lanes)Promise.all(lanes.map(l=>digest([l.request_key]))).then(keys=>{
      if(current)setMissing(compareInventory(copy.keys,keys));
    }).catch(()=>{if(current)setMissing(null);});
    return ()=>{current=false;};
  },[lanes,copy]);
  if(!missing)return <p>Operation comparison unavailable. Verify the current writer independently. Keep restore disabled.</p>;
  return <div>
    <p>{missing.onlyCurrent.length} recent operations absent from earlier inventory · {missing.onlyCopy.length} earlier operations absent from current window</p>
    {missing.onlyCurrent.map(k=><p key={k}>Writer reviewer · newer or different original · <code>{k}</code></p>)}
    {missing.onlyCopy.map(k=><p key={k}>Recovery reviewer · retained original outside current window · <code>{k}</code></p>)}
    <p>These are request fingerprints. Even matching requests can have different charges or release states. Compare original receipts independently. Keep restore disabled.</p>
  </div>;
}

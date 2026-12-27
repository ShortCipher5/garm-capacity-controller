import {PlanningReport} from "./planning-report.jsx";
import {TargetReport} from "./queue-targets.jsx";
import React,{useEffect,useRef,useState} from "react";

const stamp=x=>x?new Date(x).toLocaleString():"Unavailable";

export function Reporting({read}){
  const [report,show]=useState(null),[message,status]=useState("");
  const pending=useRef(null);
  useEffect(()=>()=>pending.current?.abort(),[]);
  async function refresh(){
    pending.current?.abort();
    const c=pending.current=new AbortController();
    show(null);status("Reading report history…");
    try{
      const v=await read("reports",{},{signal:c.signal});
      if(c.signal.aborted)return;
      if(typeof v?.enabled!=="boolean" || !Array.isArray(v.history) || v.history.length>512 ||
        v.history.some(r=>!Number.isFinite(Date.parse(r?.ledger?.at))||!r.ledger.charged))throw Error();
      status("");show(v);
    }catch{
      if(!c.signal.aborted)status("Report history unavailable. Check the writer configuration.");
    }
  }
  return <section id="reports" className="card">
    <h2>Operational reports</h2>
    <TargetReport read={read}/>
    <button onClick={refresh}>Read published reports</button>
    <p role="status">{message}</p>
    {report && (!report.enabled?<p>Scheduled reporting is disabled.</p>:<>
      <p>At read time · {report.fresh?"fresh":"stale or unavailable"} · last attempt {stamp(report.attempt)} ·
        lag {report.lag_seconds==null?"unknown":report.lag_seconds+" s"} · interval {report.interval_seconds} s</p>
      {report.error&&<p role="alert">Last attempt failed · {report.error.replaceAll("_"," ")}</p>}
      <PlanningReport history={report.planning} error={report.planning_error}/>
      <p>History shows recorded samples. Admitted counts durable lane reservations. Refusals cover up to 128 distinct retained requests in the previous day. Queue counts cover the approved observation subset. A dash means unavailable.</p>
      <div className="table-wrap"><table>
        <thead><tr><th>Sample</th><th>Admitted to date</th><th>Refused</th><th>Charged slots</th><th>Held</th><th>Recovery candidates</th><th>Waiting</th><th>Queue read</th></tr></thead>
        <tbody>{[...report.history].reverse().map(({ledger:l,waiting,queue_at,partial})=>
          <tr key={l.at}><td>{stamp(l.at)}</td><td>{l.admitted}</td><td>{l.refused??"—"}</td><td>{l.charged.runners}</td>
          <td>{l.held}</td><td>{l.recovery}</td><td>{waiting??"—"}{partial&&" · partial"}</td><td>{stamp(queue_at)}</td></tr>)}</tbody>
      </table></div>
    </>)}
  </section>;
}

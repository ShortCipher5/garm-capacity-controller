import React,{useEffect,useState,useRef,useContext} from "react";

const Forecasts=React.createContext(null);
export function ForecastProvider({read,observed,revision,children}){
  const [v,show]=useState(null),[reload,set]=useState(0);
  const reader=useRef(read);reader.current=read;
  useEffect(()=>{
    show(null);
    if(!reader.current||!observed||document.hidden)return;
    const c=new AbortController();
    let timer;
    const reset=()=>{c.abort();show(null);};
    const hidden=()=>{if(document.hidden)reset();};
    document.addEventListener("visibilitychange",hidden);
    reader.current("forecasts",{},{signal:c.signal}).then(report=>{
      if(c.signal.aborted)return;
      const matches=report.status==="observed" && Date.parse(report.feed_at)===Date.parse(observed);
      if(!matches){show({status:report.status==="observed"?"different queue snapshot":report.status,accuracy:report.accuracy});return;}
      if(!Array.isArray(report.rows)||report.rows.length>250||report.rows.some(r=>!r.key||!Number.isFinite(Date.parse(r.observed_at))))throw Error();
      const deadlines=report.rows.filter(r=>r.high_seconds>0).map(r=>Date.parse(r.valid_until));
      if(deadlines.length){
        const remaining=Math.min(...deadlines)-Date.now();
        if(!(remaining>0)){show({status:"expired",accuracy:report.accuracy});return;}
        timer=setTimeout(()=>show({status:"expired",accuracy:report.accuracy}),Math.min(120000,remaining));
      }
      show(report);
    }).catch(()=>{if(!c.signal.aborted)show({status:"unavailable"});});
    return ()=>{c.abort();clearTimeout(timer);document.removeEventListener("visibilitychange",hidden);};
  },[observed,revision,reload]);
  return <Forecasts.Provider value={read?{v,refresh:()=>set(n=>n+1)}:null}>{children}</Forecasts.Provider>;
}
export function JobForecast({identity}){
  const context=useContext(Forecasts);
  if(!context)return null;
  const v=context.v;
  const r=v?.rows?.find(row=>["source","repo","workflow","run","attempt","job"].every(k=>row.key[k]===String(identity[k])));
  if(!r)return <p>Additional wait unavailable · {v?.status||"refresh queue evidence"}</p>;
  const show=r.high_seconds>0 && r.confidence!=="withheld" && Date.parse(r.valid_until)>Date.now();
  return <p><strong>{show?"Additional wait "+(r.low_seconds||0)+"–"+r.high_seconds+" s":"Estimate withheld"}</strong> · {r.constraint.replaceAll("_"," ")}
    {r.elapsed_seconds!=null&&" · already waiting "+r.elapsed_seconds+" s"}
    {show&&" · "+r.confidence+" confidence"} · {r.samples} independent attempts from {r.comparable} candidates
    {Object.entries(r.excluded||{}).map(([why,n])=><span key={why}> · {n} {why.replaceAll("_"," ")}</span>)} · {new Date(r.observed_at).toLocaleString()}</p>;
}
export function ForecastReview(){
  const context=useContext(Forecasts);
  if(!context)return null;
  const rows=Object.entries(context.v?.accuracy||{});
  return <details><summary>Start estimates and accuracy</summary>
    <p>Estimates use observed jobs and charged routes. Actual queue time can exceed the observed lower bound. A prediction never reserves capacity.</p>
    <button onClick={context.refresh}>Refresh forecast report</button>
    <p role="status">{context.v?.status||"Read current job timing to compare."}</p>
    {rows.length===0&&<p>No retained predictions available.</p>}
    {rows.map(([cohort,a])=><p key={cohort}><strong>{cohort}</strong> · {a.completed} observed starts · {a.completed?
      a.inside+"/"+a.completed+" in range · "+Math.round(a.mean_absolute_error_seconds)+" s mean absolute midpoint error":"accuracy unavailable"} · {a.pending} pending · {a.censored} censored ({a.conflicts||0} conflicting) · {a.corrected||0} observed after censoring</p>)}
  </details>;
}

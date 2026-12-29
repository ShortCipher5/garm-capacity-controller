import React,{useEffect,useRef,useState} from "react";
import {useFreshReport} from "./fresh-report.jsx";
import {discover} from "./control.js";

const actions=new Map([["team","team"],["diagnostics","diagnostics"],["worker-control","worker-control"],["upgrade","upgrade"],["bulk","bulk"],["retention","retention"],["summaries","summaries"],["chargeback","chargeback"],["budget-settings","budget-settings"],["workflow-detail","workflow-detail"],["policy-trial","policy-trial"],["sharing","sharing"],["prediction","prediction"],["recommendations","recommendations"],["delivery-control","delivery-control"],["sizing","sizing"],["maintenance","maintenance"],["recovery-plan","recovery"],["fleet-document","fleet-document"]]);
const sections=new Map([["trust","trust"],["playback","playback"],["host-forecasts","host-forecasts"],["database-health","database-health"],["readiness","readiness"],["backups","backups"],["workers","workers"],["reports","reports"],["jobs","jobs"],["outstanding","outstanding"],["timeline","timeline"],["observation-review","observation-review"]]);

function Catalogue({v,management=false}){
  if(!Array.isArray(v?.items)||!v.revision||!management&&v.role!=="fleet_reader")return <p>Unknown catalogue. Check client compatibility.</p>;
  return <>
    <p>{v.role} · {v.listener} listener · {v.backend} · site {v.site?.slice(0,12)} · generation {v.generation} · build {v.build?.slice(0,12)}</p>
    <p>Installed qualification {v.qualification}. Ready means available for inspection. Simulation runs on detached data. Actions require independent authorization.</p>
    <p>Refresh by {new Date(v.valid_until).toLocaleString()}</p>
    <ul>{v.items.map(r=>{
      const target=(management?actions:sections).get(r.id);
      return <li key={r.id}>{target&&r.state==="ready"&&Date.parse(r.valid_until)>Date.now()?
        <a href={"#"+target} onClick={management?()=>setTimeout(()=>location.reload(),0):undefined}>{r.id}</a>:<strong>{r.id}</strong>}
        {" · "}{r.state} ({r.reason}) · {r.requires} · {r.owner}. {r.action}
        <small> Observed {new Date(r.observed_at).toLocaleString()} · expires {new Date(r.valid_until).toLocaleString()}</small>
      </li>
    })}</ul>
  </>;
}
export function Capabilities({read,scope}){
  const [v,error,refresh]=useFreshReport(read,"capabilities",scope);
  return <section className="card" id="capabilities"><h2>Feature availability</h2>
    {v?<Catalogue v={v}/>:<p role="status">{error?"Unknown or expired. Check writer access and version.":"Reading current access…"}</p>}
    <button onClick={refresh}>Check again</button>
  </section>;
}

export default function Discovery(){
  const token=useRef(null),pending=useRef(null);
  const [v,set]=useState(null),[error,fail]=useState(false);
  function reset(){pending.current?.abort();set(null);fail(false)}
  function disconnect(){reset();token.current.value=""}
  useEffect(()=>{
    function hide(){if(document.hidden)disconnect()}
    document.addEventListener("visibilitychange",hide);
    return ()=>{pending.current?.abort();document.removeEventListener("visibilitychange",hide)};
  },[]);
  useEffect(()=>{
    if(!v)return;
    const timer=setTimeout(()=>{set(null);fail(true)},Date.parse(v.valid_until)-Date.now());
    return ()=>clearTimeout(timer);
  },[v]);
  async function load(){
    reset();
    const c=pending.current=new AbortController();
    try{
      const next=await discover(token.current.value,c.signal);
      if(!c.signal.aborted)set(next);
    }catch{if(!c.signal.aborted)fail(true)}
  }
  return <main className="card"><h1>Current access</h1><a href="/">Fleet sign-in</a>
    <label>Management token for the operator certificate only<input type="password" autoComplete="off" ref={token} onChange={reset}/></label>
    <button onClick={load}>Check certificate access</button><button onClick={disconnect}>Disconnect</button>
    {error&&<p role="status">Access unknown or expired. Refresh with a current identity and compatible writer.</p>}
    {v&&<Catalogue v={v} management/>}
  </main>
}

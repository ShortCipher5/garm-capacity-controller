import React,{useRef,useEffect,useState} from "react";
import {sameTeam} from "./team-support.js";
import {control} from "./control.js";
import {TraceLink} from "./trace-link.jsx";

function Compare({option:x}){
  const [pick,set]=useState("");
  const limits=x.limits||[],holds=x.holds||[],change=limits.find(l=>l.name===pick);
  const remaining=[...holds,...limits.filter(l=>l!==change).map(l=>l.name)];
  const alternatives=limits.filter(l=>l.name!=="Occupied lane"&&Number.isSafeInteger(l.used+l.need));
  const reviewable=!["Pending assignment","Evidence unavailable"].includes(x.state);
  return <section>
    <h4>{x.profile} · {x.pool} · {x.state}</h4>
    {x.supply&&<>
      <p>Registered idle {x.supply.registered_idle??"unknown"} · matched to this job {x.supply.matched} · busy {x.supply.busy??"unknown"} · creating {x.supply.creating??"unknown"} · prepared {x.supply.prepared??"unknown"}</p>
      <p>{x.supply.reason} · {x.supply.window}</p>
    </>}
    {x.p95_target_seconds>0&&<p>p95 queue target {x.p95_target_seconds}s</p>}
    <ol>
      {holds.map(h=><li key={h}>{h}</li>)}
      {limits.map(l=><li key={l.name}>{l.name} · {l.used} used of {l.ceiling} · needs {l.need} {l.no_fit&&" · cannot fit even when empty"}</li>)}
    </ol>
    <p>{x.competing_assignments} other proposed assignments in this bounded decision.</p>
    {reviewable&&alternatives.length>0&&<>
      <label>Preview one limit change
        <select value={pick} onChange={e=>set(e.target.value)}>
          <option value="">Choose a constraint</option>
          {alternatives.map(l=><option key={l.name} value={l.name}>{l.name} · {l.ceiling} → {l.used+l.need}</option>)}
        </select>
      </label>
      {change&&<p role="status">With the same outstanding charges, {change.name} would fit.
        {remaining.length?" Remaining constraints include "+remaining.join(", ")+". No new fit demonstrated.":" No other recorded constraint remains. The decision records "+x.competing_assignments+" competing proposals potentially affected by a new start. Recheck actual eligibility before any change."}
        {" "}Preview only. A physical limit requires independent commissioning.</p>}
    </>}
    {x.original&&<TraceLink query={{request:x.original}} label="Inspect original charge"/>}
  </section>
}

export function Diagnosis({value:v,role=undefined}){
  const [expired,expire]=useState(false);
  useEffect(()=>{
    if(!v)return;
    expire(false);
    const timer=setTimeout(()=>expire(true),Math.max(0,Date.parse(v.valid_until)-Date.now()));
    const hide=()=>{if(document.hidden)expire(true)};
    document.addEventListener("visibilitychange",hide);
    return ()=>{clearTimeout(timer);document.removeEventListener("visibilitychange",hide)};
  },[v]);
  if(!v)return null;
  if(expired||!(Date.now()<Date.parse(v.valid_until)))return <p role="status">Queue evidence expired. Refresh this job before comparing limits.</p>;
  return <article className="card">
    <h3>Why job {v.key.job} is waiting · {v.state}</h3>
    <p>{v.next}</p>
    <p>Run {v.key.run} · attempt {v.key.attempt} · workflow {v.key.workflow} · {v.confidence} · read {new Date(v.observed_at).toLocaleTimeString()}
      {v.decision_at&&" · decision "+new Date(v.decision_at).toLocaleTimeString()}</p>
    <p>{v.wait?"Estimated additional wait "+(v.wait.low_seconds??0)+"–"+v.wait.high_seconds+" s · "+v.wait.confidence+" confidence from "+v.wait.samples+" samples.":"Additional wait unavailable."} Only verified retirement can release a charge.</p>
    {v.options?.map(x=><Compare key={v.decision_at+x.pool} option={x}/>)}
    {!role&&<><a href="#broker-policy">Review repository policy</a> · <a href="/#team" target="_blank" rel="noopener noreferrer">Open scoped request inbox in a new tab</a></>}
    {role==="repository_admin"&&<a href="#request-inbox" onClick={e=>{e.preventDefault();const el=document.getElementById("request-inbox");el?.focus();el?.scrollIntoView()}}>Review a capacity request</a>}
    {role==="developer"&&<p>Share this job identity with your repository administrator to request a change.</p>}
  </article>
}

export function TeamWaiting({team,revoked}){
  const role=team.role;
  const [filter,filterBy]=useState(""),[responsible,explain]=useState(false);
  const list=useRef(null),teamPanel=useRef(null),jumpButton=useRef(null);
  useEffect(()=>{if(responsible)teamPanel.current?.focus()},[responsible]);
  const [page,show]=useState(null),[v,select]=useState(null),[msg,status]=useState("");
  const request=useRef(null),origin=useRef(null),detail=useRef(null);
  useEffect(()=>()=>request.current?.abort(),[]);
  useEffect(()=>{
    if(!page)return;
    const timer=setTimeout(()=>{request.current?.abort();show(null);select(null);status("Refresh the queue to confirm current access.")},Math.max(0,Date.parse(page.valid_until)-Date.now()));
    return ()=>clearTimeout(timer)
  },[page]);
  useEffect(()=>{
    if(!v)return;
    detail.current?.focus();
    const timer=setTimeout(()=>{
      request.current?.abort();
      if(detail.current?.contains(document.activeElement)){
        (origin.current?.isConnected?origin.current:list.current)?.focus();
      }
      explain(false);select(null);status("Queue evidence expired. Refresh this job before comparing limits.");
    },Math.max(0,Date.parse(v.valid_until)-Date.now()));
    return ()=>clearTimeout(timer);
  },[v]);
  async function showTeam(){
    request.current?.abort();
    const c=request.current=new AbortController();
    try{
      const current=await control("team","",null,c.signal);
      if(c.signal.aborted)return;
      if(!sameTeam(team,current)||!(Date.now()<Date.parse(v.valid_until))){revoked();return}
      explain(true);
    }catch{if(!c.signal.aborted)revoked()}
  }
  async function load(job){
    request.current?.abort();
    const c=request.current=new AbortController();
    explain(false);select(null);if(!job)show(null);status("Reading queue…");
    try{
      let data;
      try{data=await control("team-waiting","",job,c.signal)}
      catch{data=null}
      if(c.signal.aborted)return;
      const current=await control("team","",null,c.signal);
      if(c.signal.aborted)return;
      if(!sameTeam(team,current)){revoked();return}
      if(!data){show(null);status("Queue changed. Read the queue again.");list.current?.focus();return}
      if(c.signal.aborted)return;
      if(!(Date.now()<Date.parse(data.valid_until)))throw Error();
      if(job)select(data);else show(data);
      status("");
    }catch{if(!c.signal.aborted)revoked()}
  }
  useEffect(()=>{
    if(!["developer","repository_admin"].includes(role))return;
    const jump=e=>{origin.current=e.detail.origin;load(e.detail.key)};
    window.addEventListener("team-job",jump);
    return ()=>window.removeEventListener("team-job",jump)
  },[]);
  if(!["developer","repository_admin"].includes(role))return null;
  return <section><h2>Waiting jobs</h2>
    <button ref={list} onClick={()=>load()}>Read repository queue</button>
    <p role="status">{msg}</p>
    {page&&<>
      <p>{page.jobs?.length||0} queued jobs, longest known wait first {page.limited&&" · partial coverage"}</p>
      <label>Filter by workflow<input value={filter} onChange={e=>filterBy(e.target.value)}/></label>
      {page.jobs?.filter(k=>String(k.workflow).includes(filter)).map(key=><p key={JSON.stringify(key)}>Workflow {key.workflow} · run {key.run} · attempt {key.attempt}
        <button onClick={e=>{origin.current=e.currentTarget;load(key)}}>Why is job {key.job} waiting?</button></p>)}
    </>}
    {v&&<div ref={detail} tabIndex={-1}><Diagnosis value={v} role={role}/>
      <button ref={jumpButton} onClick={showTeam}>Responsible team</button>
      {responsible&&<section tabIndex={-1} ref={teamPanel} aria-label="Responsible team">
        <h4>Repository administrators for {team.scope}</h4>
        <p>Review routing with this repository’s administrator. Fleet operators decide limit changes.</p>
        <button onClick={()=>{explain(false);jumpButton.current?.focus()}}>Return to job</button>
      </section>}
      <button onClick={()=>{request.current?.abort();select(null);(origin.current?.isConnected?origin.current:list.current)?.focus()}}>Return to waiting jobs</button>
    </div>}
  </section>
}

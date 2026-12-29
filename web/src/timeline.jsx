import {Diagnosis} from "./diagnosis.jsx";
import React,{useEffect,useRef,useState} from "react";
import {downloadHistory} from "./comparisons.js";

const jobFields=["source","repository","workflow","run","attempt","job"];
const stamp=t=>t?new Date(t).toLocaleString():"unavailable";
const list=(events,key)=>[...new Set(events.map(e=>e[key]).filter(Boolean))].sort();
const empty={host:"",kind:"",from:"",until:"",matches:false};
function TimelineRows({view:v}) {
  const [f,set]=useState(empty);
  const onChange=e=>set({...f,[e.target.name]:e.target.type==="checkbox"?e.target.checked:e.target.value});
  const rows=v.events.filter(e=>(!f.host||e.host===f.host)&&(!f.kind||e.kind===f.kind)&&(!f.matches||!e.context)&&
    (!f.from||Date.parse(e.at)>=Date.parse(f.from))&&(!f.until||Date.parse(e.at)<Date.parse(f.until)));
  const redacted=()=>downloadHistory("operation-timeline.json",{schema:"operation-timeline/v1",conflict:v.conflict,gaps:v.gaps,
    ledger_at:v.ledger_at,archive_at:v.archive_at,incidents_at:v.incidents_at,
    events:rows.map(({kind,source,at,context,conflict,duplicate})=>({kind,source,at,context,conflict,duplicate}))});
  const r=v.resources;
  return <>
    <Diagnosis value={v.diagnosis}/>
    <p>Ledger read {stamp(v.ledger_at)} · archive read {stamp(v.archive_at)} · last matching observation {stamp(v.last_observed)} · incident check {stamp(v.incidents_at)}</p>
    <details><summary>Exact identity and charge</summary>
      {Object.entries(v.identity).map(([k,x])=>x && <p key={k}>{k} <code style={{overflowWrap:"anywhere"}}>{x}</code></p>)}
      <p>{r.runners ? r.runners+" slots · "+r.cpu_millis+" mCPU · "+r.ram_mib+" MiB RAM · "+r.disk_mib+" MiB disk" : "Resource evidence unavailable"}</p>
    </details>
    {v.conflict&&<p role="alert">Conflicting records. Verify the original journal before using this history.</p>}
    {!!v.gaps.length&&<p>Missing or uncertain · {v.gaps.join(" · ")}</p>}
    <p>Context includes nearby policy, reconciliation and incident events, and historical observations without a confirmed source. Repeated observations can describe one transition.</p>
    <div className="host-filter">
      {["host","kind"].map(key=><label key={key}>{key==="kind"?"Event":"Host"} <select name={key} value={f[key]} onChange={onChange}>
        <option value="">All</option>{list(v.events,key).map(x=><option key={x}>{x}</option>)}</select></label>)}
      <label>From <input type="datetime-local" name="from" value={f.from} onChange={onChange}/></label>
      <label>Before <input type="datetime-local" name="until" value={f.until} onChange={onChange}/></label>
      <label><input type="checkbox" name="matches" checked={f.matches} onChange={onChange}/> Identity matches only</label>
      <button onClick={()=>set(empty)}>Reset filters</button>
      <button onClick={redacted}>Export redacted events</button>
    </div>
    <p>{rows.length} of {v.events.length} events · local time</p>
    <div className="table-wrap"><table>
      <thead><tr><th>Time</th><th>Event</th><th>Host</th><th>Source</th><th>Evidence</th></tr></thead>
      <tbody>{rows.map((e,i)=><tr key={i}><td><time dateTime={e.at} title={e.at}>{stamp(e.at)}</time></td>
        <td>{e.kind.replaceAll("_"," ")} {e.detail}</td><td>{e.host||"—"}</td><td>{e.source}</td>
        <td>{e.context?"Context":"Identity match"}{e.conflict&&" · conflict"}{e.duplicate&&" · duplicate"}</td></tr>)}</tbody>
    </table></div>
  </>;
}

export function Timeline({read,selection}){
  const [fields,set]=useState({request:""}),[view,show]=useState(null),[status,message]=useState("");
  const pending=useRef(null),root=useRef(null),reader=useRef(read);
  reader.current=read;
  function clear(){
    pending.current?.abort();show(null);message("");
  }
  async function load(q){
    clear();
    const c=pending.current=new AbortController();
    message("Reading timeline…");
    try{
      const v=await reader.current("timeline",q,{signal:c.signal});
      if(c.signal.aborted)return;
      if(!v?.identity||!v.resources||!Array.isArray(v.events)||v.events.length>640||!Array.isArray(v.gaps)||
        v.events.some(e=>!Number.isFinite(Date.parse(e.at))||typeof e.kind!=="string"||typeof e.context!=="boolean"))throw Error();
      show(v);message("");
    }catch{if(!c.signal.aborted)message("Timeline unavailable. Check the full attempt identity or request digest.");}
  }
  useEffect(()=>{
    if(selection){
      set(selection.query);load(selection.query);
      root.current.focus();root.current.scrollIntoView();
    }
    return ()=>pending.current?.abort();
  },[selection]);
  return <section id="timeline" className="card" tabIndex={-1} ref={root}>
    <h2>Operation timeline</h2>
    <p>Search by original lane or stock request, or provide all six job fields. Simulation is excluded.</p>
    <form onSubmit={e=>{e.preventDefault();load(fields.request?{request:fields.request}:Object.fromEntries(jobFields.map(k=>[k,fields[k]])));}}>
      <div className="host-filter">{["request",...jobFields].map(k=><label key={k}>{k} <input value={fields[k]||""}
        maxLength={64} required={k!=="request"&&!fields.request} pattern={k==="request"?"[a-f0-9]{64}":k==="source"?undefined:"[1-9][0-9]*"}
        onChange={e=>{clear();set(k==="request"?{request:e.target.value}:{...fields,request:"",[k]:e.target.value});}}/></label>)}</div>
      <button>Read timeline</button>
    </form>
    {selection&&<button onClick={()=>{const origin=selection.origin;if(origin?.isConnected){origin.focus();origin.scrollIntoView();}else location.hash=selection.query.job?"jobs":"outstanding";}}>Return to originating record</button>}
    <p role="status">{status}</p>{view&&<TimelineRows view={view}/>}
  </section>;
}

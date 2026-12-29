import React,{useState,useRef,useEffect,useContext} from "react";
import {control} from "./control.js";
import {TraceContext} from "./trace-link.jsx";
import "./palette.css";

export function Palette({read,team,origin,close}){
  const trace=useContext(TraceContext),dialog=useRef(null),input=useRef(null),current=useRef(null),reader=useRef(read);
  reader.current=read;
  const [q,type]=useState(""),[kind,filter]=useState(""),[page,go]=useState({offset:0,snapshot:""});
  const [result,show]=useState(null),[msg,status]=useState(""),[i,choose]=useState(0),[detail,inspect]=useState(null);
  const rows=result?.rows||[];
  useEffect(()=>{
    const d=dialog.current;
    d.showModal();input.current.focus();
    return ()=>{current.current?.abort();d.close()};
  },[]);
  function clear(){
    current.current?.abort();show(null);inspect(null);choose(0);go({offset:0,snapshot:""});
  }
  const query=async(signal,body)=>{
    const value=team?await control("team-search","",body,signal):await reader.current("search",body,{signal});
    if(!Array.isArray(value.rows)||value.rows.length>20||!value.snapshot||!(Date.parse(value.valid_until)>Date.now()))throw Error();
    return value;
  };
  useEffect(()=>{
    const c=current.current=new AbortController();
    show(null);choose(0);inspect(null);status("Searching…");
    let expiry;
    const timer=setTimeout(async()=>{
      try{
        const v=await query(c.signal,{q,kind,...page});
        if(c.signal.aborted)return;
        show(v);status(v.total+" visible matches");
        expiry=setTimeout(()=>{current.current?.abort();show(null);inspect(null);status("Evidence expired. Refresh search.")},Date.parse(v.valid_until)-Date.now());
      }catch{if(!c.signal.aborted){show(null);status("Search unavailable or results changed. Refresh access or restart search.")}}
    },180);
    return ()=>{clearTimeout(timer);clearTimeout(expiry);c.abort()};
  },[q,kind,page]);
  useEffect(()=>{dialog.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({block:"nearest"})},[i]);
  async function select(n){
    if(!result||!rows[n])return;
    current.current?.abort();
    const c=current.current=new AbortController();
    try{
      const v=await query(c.signal,{q,kind,offset:page.offset,snapshot:result.snapshot});
      if(c.signal.aborted)return;
      if(v.snapshot!==result.snapshot||!v.rows[n])throw Error();
      const row=v.rows[n];
      if(row.kind==="command"){navigate(row);return}
      inspect(row);choose(n);
      requestAnimationFrame(()=>dialog.current?.querySelector("article")?.focus());
    }catch{if(!c.signal.aborted){show(null);inspect(null);status("Access or results changed. Refresh search.")}}
  }
  function navigate(row){
    if(!(Date.now()<Date.parse(result?.valid_until)))return;
    if(row.job){
      const {repo,...rest}=row.job;
      close(false);
      if(team)window.dispatchEvent(new CustomEvent("team-job",{detail:{key:row.job,origin}}));
      else trace?.({...rest,repository:repo},origin);
    }else if(row.request){
      close(false);trace?.({request:row.request},origin);
    }else if(row.target){
      if(!/^[a-z0-9-]+$/.test(row.target))return;
      close(false);
      if(!team)location.hash=row.target;
      requestAnimationFrame(()=>{
        const el=document.getElementById(row.target);
        if(!el)return;
        if(el instanceof HTMLDetailsElement)el.open=true;
        el.tabIndex=-1;el.focus();el.scrollIntoView({block:"start"});
      });
    }
  }
  function move(offset){
    current.current?.abort();show(null);go({offset,snapshot:result.snapshot});input.current.focus();
  }
  function key(e){
    if(e.isComposing)return;
    if(e.key==="Escape"){e.preventDefault();close(true);return}
    if(e.target!==input.current||rows.length===0)return;
    if(e.key==="Enter"){e.preventDefault();select(i);return}
    if(["ArrowUp","ArrowDown","Home","End"].includes(e.key)){
      e.preventDefault();inspect(null);
      choose(e.key==="Home"?0:e.key==="End"?rows.length-1:(i+(e.key==="ArrowUp"?-1:1)+rows.length)%rows.length)
    }
  }
  return <dialog ref={dialog} className="palette" aria-labelledby="find-title" onKeyDown={key} onCancel={e=>{e.preventDefault();close(true)}}>
    <header><h2 id="find-title">Find and review</h2><button onClick={()=>close(true)}>Close</button></header>
    <label>Object or command<input ref={input} role="combobox" autoComplete="off" aria-expanded={!!result} aria-controls="find-results"
      aria-activedescendant={rows[i]?"find-"+i:undefined} value={q} maxLength={128} placeholder="Job ID, host name, workflow:42…"
      onChange={e=>{clear();type(e.target.value)}}/></label>
    <label>Object type <select value={kind} onChange={e=>{clear();filter(e.target.value)}}>
      <option value="">All permitted objects</option>
      {(team?["repository","host","pool","workflow","job","request","command"]:["job","charge","host","repository","pool","workflow","group","policy","incident","command"]).map(k=><option key={k}>{k}</option>)}
    </select></label>
    <p role="status">{msg}</p>
    {!result&&<button onClick={clear}>Restart search</button>}
    {result&&<><p>Site {result.site.slice(0,12)} · generation {result.generation} · policy {result.revision}</p>
      {result.unavailable?.length>0&&<p>Unavailable or limited · {result.unavailable.join(", ")}</p>}</>}
    {detail&&<article tabIndex={-1}><h3>{detail.kind} · {detail.id}</h3>
      <p>{detail.detail}</p>
      {(detail.target||detail.request||detail.job)&&<button onClick={()=>navigate(detail)}>{detail.job?(team?"Inspect wait":"Open timeline"):detail.request?"Inspect original":"Open review"}</button>}
      <button onClick={()=>{inspect(null);input.current.focus()}}>Back to matches</button>
    </article>}
    <div role="listbox" id="find-results" aria-label="Matching objects">
      {rows.map((r,n)=><div role="option" id={"find-"+n} aria-selected={i===n} key={n} onClick={()=>select(n)}>
        <strong>{r.kind} · {r.id}</strong><br/>{r.detail}
      </div>)}
    </div>
    {result&&<footer><button disabled={!page.offset} onClick={()=>move(page.offset-20)}>Previous</button>
      {rows.length>0&&<span>{page.offset+1}–{page.offset+rows.length} of {result.total}</span>}
      <button disabled={page.offset+20>=result.total} onClick={()=>move(page.offset+20)}>Next</button></footer>}
  </dialog>
}

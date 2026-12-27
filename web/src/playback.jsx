import React,{useState,useEffect,useRef} from "react";
import {downloadJSON} from "./control.js";

function saved(){
 const x=location.hash.match(/^#playback\/([a-f0-9]{64})\/([a-f0-9]{64})\/(\d{1,4})$/);
 return x?{scope:x[1],frame:x[2],index:Number(x[3])}:null;
}
function Cursor({read}){
 const [position,seek]=useState(saved),[report,show]=useState(null),[error,fail]=useState(false);
 const [playing,play]=useState(false),[speed,setSpeed]=useState(1),[low,start]=useState(""),[high,end]=useState("");
 const [filter,setFilter]=useState(""),[policy,simulate]=useState("");
 const request=useRef(read);request.current=read;
 useEffect(()=>{
  const reset=()=>{play(false);seek(saved())};
  window.addEventListener("hashchange",reset);return ()=>window.removeEventListener("hashchange",reset);
 },[]);
 useEffect(()=>{
  let c,timer;
  function refresh(){
   clearTimeout(timer);c?.abort();fail(false);
   if(document.hidden){show(null);play(false);return}
   const req=c=new AbortController();
   const params=position?{scope:position.scope,frame:position.frame}:{};
   request.current("playback",params,{signal:req.signal}).then(v=>{
    if(req.signal.aborted)return;
    const ttl=Date.parse(v.valid_until)-Date.now();
    if(v.version!==1||!(ttl>0)||!v.frame?.ID||position&&(v.scope!==position.scope||v.frame.ID!==position.frame))throw Error();
    show(v);
    if(!position)seek({scope:v.scope,frame:v.frame.ID,index:0});
    timer=setTimeout(()=>{show(null);refresh()},ttl);
   }).catch(()=>{if(!req.signal.aborted){fail(true);play(false);show(null)}});
  }
  refresh();document.addEventListener("visibilitychange",refresh);
  return ()=>{c?.abort();clearTimeout(timer);document.removeEventListener("visibilitychange",refresh)};
 },[position?.scope,position?.frame]);
 const frame=report?.frame,points=report?.index||[],at=points.findIndex(x=>x.ID===position?.frame);
 const events=frame?.Events||[],cursor=position?.index||0;
 const first=Math.max(0,points.findIndex(x=>x.ID===low));
 const last=high?points.findIndex(x=>x.ID===high):points.length-1;
 function go(i,index=0){
  if(!points[i]||i<first||i>last){play(false);return}
  if(i!==at)show(null);
  seek({scope:report.scope,frame:points[i].ID,index});
 }
 function step(d){
  if(d>0&&cursor+1<events.length)go(at,cursor+1);
  else if(d<0&&cursor>0)go(at,cursor-1);
  else go(at+d,d<0?Math.max(0,(points[at-1]?.Events||0)-1):0);
 }
 useEffect(()=>{
  if(!playing||!report||at<0)return;
  const id=setTimeout(()=>step(1),1000/speed);
  return ()=>clearTimeout(id);
 },[playing,speed,report,at,cursor,first,last]);
 if(!report||!frame||at<0||position&&frame.ID!==position.frame)return <p role="status">{error?"No authorized checkpoint. Check the retained range, reporting worker and current access.":"Opening recorded checkpoint…"} {error&&<button onClick={()=>{history.replaceState(null,"","#playback");seek(null);if(!position)location.reload()}}>Read latest</button>}</p>;
 const focus=events[cursor],match=x=>!filter||JSON.stringify(x).toLowerCase().includes(filter.toLowerCase());
 const jobs=frame.Jobs||[],charges=frame.Charges||[];
 const selected=(x)=>!!focus&&(focus.Job&&x.Key===focus.Job||focus.Original&&x.Original===focus.Original);
 const pointOptions=points.map((x,i)=><option key={x.ID} value={x.ID}>{i+1} · {x.At} {x.Gap?" · gaps":""}</option>);
 return <div tabIndex={0} aria-label="Playback controls. Arrow keys step through events. Space pauses or plays." onKeyDown={e=>{
  if(e.target!==e.currentTarget||!["ArrowLeft","ArrowRight"," "].includes(e.key))return;
  e.preventDefault();if(e.key===" ")play(!playing);else{play(false);step(e.key==="ArrowLeft"?-1:1)}
 }}>
 <p>Recorded evidence · {frame.At} · generation {frame.Generation} · audit {frame.Head} · policy {frame.Revision} ({frame.Policy.slice(0,10)})</p>
 <p>Each checkpoint is an atomic display step. Events in the same batch share the last confirmed state. Use the arrow keys to step and space to pause.</p>
 {report.cut&&<p>Retention cut. Earlier history is unavailable.</p>}
 {(frame.Gaps||[]).map((x,i)=><p key={i} role="status">{x}</p>)}
 <label>First checkpoint<select value={low} onChange={e=>{play(false);const index=points.findIndex(x=>x.ID===e.target.value); start(e.target.value);end("");if(index>at)seek({scope:report.scope,frame:e.target.value,index:0})}}><option value="">Earliest available</option>{pointOptions}</select></label>
 <label>Last checkpoint<select value={high} onChange={e=>{play(false);end(e.target.value);if(e.target.value&&points.findIndex(x=>x.ID===e.target.value)<at)seek({scope:report.scope,frame:e.target.value,index:0})}}><option value="">Latest available</option>{pointOptions.slice(first)}</select></label>
 <label>Seek · {at+1} of {points.length}<input type="range" min={first} max={Math.max(first,last)} value={at} onChange={e=>{play(false);go(Number(e.target.value))}}/></label>
 <button onClick={()=>{play(false);step(-1)}}>Previous event</button>
 <button onClick={()=>play(!playing)}>{playing?"Pause":"Play"}</button>
 <button onClick={()=>{play(false);step(1)}}>Next event</button>
 <label>Speed<select value={speed} onChange={e=>setSpeed(Number(e.target.value))}>{[0.5,1,2,4,8].map(x=><option key={x} value={x}>{x}×</option>)}</select></label>
 <a href={"#playback/"+report.scope+"/"+frame.ID+"/"+cursor} target="_blank" rel="noreferrer">Open saved position</a>
 <button onClick={()=>downloadJSON("redacted-checkpoint",{version:1,checkpoint:frame})}>Export redacted checkpoint</button>
 <label>Filter by job, original, host, source or state<input value={filter} onChange={e=>setFilter(e.target.value)}/></label>
 <p>{jobs.filter(x=>x.State==="queued").length} queued · {jobs.filter(x=>x.State==="in_progress").length} running · {charges.filter(x=>["ownership","conflict","missing"].includes(x.Condition)).length} held or uncertain</p>
 <p>Remaining fleet budget {Object.entries(frame.Free).map(([k,v])=>k+" "+v).join(" · ")}. Eligibility and host constraints still apply.</p>
 <p>Open incidents · {frame.Incidents?.join(", ")||"none recorded"}</p>
 <h3>Supporting evidence · {events.length} events</h3>
 {focus&&<article><p>{focus.Kind} · {focus.Source} · event {focus.At} · known {focus.Seen} {focus.Late&&" · late"} {focus.Conflict&&" · uncertain identity"}</p>
 <p>Job {focus.Job||"unknown"} · original {focus.Original||"unknown"}</p></article>}
 <details><summary>Ordered batch</summary>{events.map((e,i)=>match(e)&&<button key={i} onClick={()=>{play(false);go(at,i)}}>{i+1} · {e.Kind} · {e.Identity} {e.Late?"late":""}</button>)}</details>
 <details open><summary>Jobs and original resources</summary>
 {jobs.filter(match).map(x=><p key={x.Key}><button onClick={()=>setFilter(x.Key)}>{x.Key}</button> {x.State} · {x.At} · {x.Host} · {x.Original} {selected(x)&&" · selected event"}</p>)}
 {charges.filter(match).map(x=><p key={x.Original}><button onClick={()=>setFilter(x.Original)}>{x.Original}</button> {x.Host} · {x.Job} · {x.State} · {x.Condition} · {x.Size.runners} slots {selected(x)&&" · selected event"}</p>)}</details>
 <h3>Simulation · frozen demand and charges</h3>
 <p>Omitted {frame.Omitted} queued jobs. No capacity or policy changes. Estimates hold setup, duration and already committed resources fixed.</p>
 <label>Alternative placement<select value={policy} onChange={e=>simulate(e.target.value)}><option value="">Choose a recorded alternative</option>{Object.keys(frame.Scenarios||{}).map(x=><option key={x}>{x}</option>)}</select></label>
 {!Object.keys(frame.Scenarios||{}).length&&<p>No supported comparison at this checkpoint.</p>}
 {frame.Scenarios?.[policy]?.filter(match).map(x=><p key={x.Job}>{x.Job} · {x.Before} → {x.After} · {x.Change} · wait {x.CurrentWait??"unknown"} → {x.ProposedWait??"unknown"} s</p>)}
 </div>
}
export function Playback({read,scope}){
 return <section id="playback" className="card"><h2>Fleet playback</h2><Cursor key={scope} read={read}/></section>
}

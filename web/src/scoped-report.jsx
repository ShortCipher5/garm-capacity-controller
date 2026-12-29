import React,{useEffect,useRef,useState} from "react";
import {control,discover,downloadJSON} from "./control.js";

export function ScopedReport({path,title,filters=null,children}){
 const token=useRef(null), pending=useRef(null), clock=useRef(null);
 const [report,set]=useState(null),[status,say]=useState("");
 function clear(){
  pending.current?.abort(); clearTimeout(clock.current); set(null);say("");
 }
 useEffect(()=>{
  function hide(){if(document.hidden){clear();token.current.value=""}}
  document.addEventListener("visibilitychange",hide);
  return ()=>{document.removeEventListener("visibilitychange",hide);clearTimeout(clock.current);pending.current?.abort()};
 },[]);
 async function submit(event,format){
  event.preventDefault();
  const args=Object.fromEntries([...new FormData(event.currentTarget.form||event.currentTarget)].filter(([,v])=>v));
  clear();
  const c=pending.current=new AbortController();
  say("Reading current evidence…");
  try{
   const cap=await discover(token.current.value,c.signal,path);
   const v=await control(path,token.current.value,args,c.signal);
   if(c.signal.aborted)return;
   const expiry=Math.min(Date.parse(cap.valid_until),Date.parse(v.valid_until));
   if(v.version!==1||!(expiry>Date.now()))throw Error();
   if(format==="json")downloadJSON(path,v);
   if(format==="csv"){
    if(!v.csv)throw Error();
    const a=document.createElement("a");
    a.href=URL.createObjectURL(new Blob([v.csv],{type:"text/csv;charset=utf-8"}));
    a.download=path+".csv"; a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
   }
   set({v,role:cap.role});say("Evidence at "+v.observed_at+" · refresh by "+v.valid_until);
   clock.current=setTimeout(()=>{clear();say("Expired. Refresh to reconfirm access.")},expiry-Date.now());
  }catch(error){if(!c.signal.aborted)say(error.reason||"No fresh report. Check access, filters and source coverage.")}
 }
 return <main className="card"><h1>{title}</h1><a href="/">Operator console</a> · <a href="/#team" target="_blank" rel="noreferrer">Team access</a>
 <form onSubmit={e=>submit(e)} onChange={clear}>
 <label>Management token for fleet operator only<input type="password" autoComplete="off" ref={token}/></label>
 <p>Repository users sign in with their approved certificate alone.</p>
 {filters}
 <button>Refresh report</button>
 <button type="button" onClick={e=>submit(e,"json")}>Refresh and export JSON</button>
 {report?.v.csv&&<button type="button" onClick={e=>submit(e,"csv")}>Refresh and export CSV</button>}
 <button type="button" onClick={()=>{clear();token.current.value=""}}>Disconnect</button>
 </form>
 <p role="status">{status}</p>
 {report&&children(report.v,report.role)}
 </main>
}

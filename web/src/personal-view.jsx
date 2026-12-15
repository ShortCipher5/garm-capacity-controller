import React,{useState} from "react";
import {digest} from "./operator-preferences.js";
import {emptyWorkflowFilter,filterAttempts,matchesAttempt,matchesJob,repositoryKey} from "./ci-health-filters.js";
import {ciWorkflowKey} from "./ci-health-counts.js";

const key="garm.history.views.v1";
function stored(){
  const items=JSON.parse(localStorage.getItem(key)||"[]");
  if(!Array.isArray(items)||items.length>12)throw Error();
  return items.filter(x=>typeof x?.name==="string"&&/^[a-zA-Z0-9 _-]{1,32}$/.test(x.name));
}
export function PersonalView({attempts,recorded,filter,setFilter}){
  const [name,setName]=useState("");
  const [note,setNote]=useState("");
  const [views,setViews]=useState(()=>{try{return stored();}catch{return [];}});
  function write(next){
    if(next.length>12)throw Error();
    if(next.length)localStorage.setItem(key,JSON.stringify(next));
    else localStorage.removeItem(key);
    setViews(next);
  }
  async function save(){
    try{
      if(!/^[a-zA-Z0-9 _-]{1,32}$/.test(name.trim()))throw Error();
      const item={name:name.trim(),from:filter.from,to:filter.to};
      for(const field of ["repo","workflow","profile","server","group"])if(filter[field])item[field]=await digest([field,filter[field]]);
      write([...stored().filter(v=>v.name!==item.name),item]);
      setNote("Saved filters only. Exact job and run IDs stay in this session.");
    }catch{setNote("Use a short alias and at most 12 views on a private browser with storage enabled.");}
  }
  async function restore(v){
    try{
      const next={...emptyWorkflowFilter,from:v.from||"",to:v.to||""};
      if(![next.from,next.to].every(t=>typeof t==="string"&&(!t||/^\d{4}-\d{2}-\d{2}$/.test(t))))throw Error();
      const choices={group:new Set(),repo:new Set(),workflow:new Set(),server:new Set(),profile:new Set()};
      for(const a of [...attempts,...recorded]){
        choices.repo.add(repositoryKey(a));choices.workflow.add(ciWorkflowKey(a));
        for(const p of [a,...(a.jobs||[]).map(j=>j.resource_usage?.measured?.placement)]){
          if(p?.group_id)choices.group.add(p.group_id);
          if(p?.server)choices.server.add(p.server);
          if(p?.profile)choices.profile.add(p.profile);
        }
      }
      for(const field of Object.keys(choices))if(v[field]){
        for(const id of choices[field])if(await digest([field,id])===v[field]){next[field]=id;break;}
        if(!next[field])throw Error();
      }
      if(!filterAttempts(attempts,next).length&&!recorded.some(r=>matchesAttempt(r,next)&&matchesJob(r.job_id,r,next)))throw Error();
      setFilter(next);setNote("Applied to the current observation.");
    }catch{setNote("Scope or dates unavailable in the current observation. Check access and refresh.");}
  }
  return <details><summary>Personal history views</summary>
    <p>Private browsers only. A non-sensitive alias, UTC dates and fingerprints of repository, workflow, server, original group and profile filters stay on this origin.</p>
    <label>View alias <input maxLength={32} value={name} onChange={e=>setName(e.target.value)}/></label>
    <button type="button" onClick={save}>Save or replace named view</button>
    {views.map(v=><button type="button" key={v.name} onClick={()=>restore(v)}>Open {v.name}</button>)}
    <button type="button" disabled={!views.length} onClick={()=>{try{write([]);setNote("Saved views removed.");}catch{setNote("Clear site storage to remove views.");}}}>Remove personal views</button>
    <p role="status">{note}</p>
  </details>;
}

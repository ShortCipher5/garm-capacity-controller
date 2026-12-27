import React from "react";

export function PlacementModel({policy, update}) {
  const model = policy.placement_model ?? {version:1,currency:"",routes:[]};
  const change = patch => update({...model,...patch});
  const pools = policy.repositories.flatMap(r=>r.pools.map(p=>p.id));
  return <details>
    <summary>Execution estimates · {model.routes.length} routes</summary>
    <p>Use expected seconds from placement to completion including startup, and cost per execution in millionths of one currency unit. Estimate-based strategies revert to default ordering for the entire plan when a queued route has missing, mismatched or expired evidence.</p>
    <label>Currency code<input value={model.currency} maxLength={3} pattern="[A-Z]{3}" required={!!policy.placement_model} onChange={e=>change({currency:e.target.value.toUpperCase()})}/></label>
    {model.routes.map((r,i)=>{
      const set = (name,value)=>change({routes:model.routes.map((row,n)=>n===i?{...row,[name]:value}:row)});
      return <fieldset key={i}><legend>Route {i+1}</legend>
        <label>Pool<select required value={r.pool} onChange={e=>set("pool",e.target.value)}>
          <option value="">Choose a pool</option>{pools.map(p=><option key={p}>{p}</option>)}
        </select></label>
        {["host","profile"].map(name=><label key={name}>{name}<input value={r[name]} required onChange={e=>set(name,e.target.value)}/></label>)}
        {[["completion_seconds","Completion seconds",1],["cost_micros","Cost in millionths",0],["valid_until","Expires at Unix second",1]].map(([name,label,min])=>
          <label key={name}>{label}<input type="number" min={min} required value={r[name]} onChange={e=>set(name,e.target.value===""?"":Number(e.target.value))}/></label>)}
        {r.valid_until>0 && r.valid_until*1000<=Date.now() && <strong>Expired</strong>}
        <button type="button" onClick={()=>change({routes:model.routes.filter((_,n)=>n!==i)})}>Remove estimate</button>
      </fieldset>
    })}
    <button type="button" disabled={model.routes.length>=1000} onClick={()=>change({routes:[...model.routes,{pool:"",host:"",profile:"",completion_seconds:"",cost_micros:"",valid_until:""}]})}>Add estimate</button>
  </details>
}

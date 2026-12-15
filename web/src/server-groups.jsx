import {SelectedPools} from "./repository-selection.jsx";
import React from 'react';

// Configured membership is distinct from any observed host location and from
// runner load. In particular edits do not add up repository and host charges.
export function ServerGroups({onAssigned,view,savedPolicy,stale,change,commissioned=false}) {
  // Older APIs don't understand group writes. Don't present a control that can
  // silently disappear on upgrade/downgrade.
  if (!Array.isArray(view.eligible_hosts) || !view.group_charges) return null;
  const groups=view.policy.groups||[], repos=view.policy.repositories;
  const set=(i,patch)=>change(groups.map((g,n)=>n===i?{...g,...patch}:g));
  const toggle=(list,id)=>list.includes(id)?list.filter(v=>v!==id):[...list,id];
  function addGroup(parent){
    change([...groups,{id:crypto.randomUUID(),...(parent ? {parent_id:parent.id} : {}),name:'',hosts:[],repositories:[],pools:[],limit:{cpu_millis:0,ram_mib:0,disk_mib:0,runners:0}}]);
  }
  function eligibleRows(g) {
    if (!g.parent_id) return repos;
    const parent = groups.find(row => row.id === g.parent_id);
    return repos.map(r => ({...r, pools:r.pools.filter(p => parent.repositories.includes(r.id) || parent.pools.includes(p.id))}))
      .filter(r => r.pools.length || parent.repositories.includes(r.id));
  }
  function pick(i,g,field,id,label,invalid=false){
    return <label key={id}><input type="checkbox" disabled={invalid || (commissioned && !g.parent_id)} checked={g[field].includes(id)} onChange={()=>set(i,{[field]:toggle(g[field],id)})}/>{label}</label>;
  }
  return <section aria-label="Server groups"><h3>Shared server groups</h3>
    <p>Groups can share a server. Each pool belongs to one group and every placement draws from the same physical server budget. {commissioned ? "An operator-managed scaling group can limit a subset of a commissioned group, and can be created, edited or removed here. Runners in a scaling group count toward both limits. Commissioned outer groups pin their enrolled pools; create a new outer group while enrolling a new scope, and drain affected hosts or pools to zero charges with fresh inventory before changing membership." : "Selecting a repository includes all its policy pools, including pools added later. Alternatively, select individual pools."} Zero CPU, RAM or runner slots pauses growth. A zero disk ceiling uses the existing server and pool disk budgets.</p>
    <p>These caps apply inside the SQLite admission ledger. They do not prove that a deployed GARM provider routes every creation through this controller.</p>
    <h4>Saved group limits and charges {stale?'(stale, reload required)':''}</h4>
    {!(savedPolicy.groups||[]).length && <p>No saved groups.</p>}
    {(savedPolicy.groups||[]).map(g=>{const used=view.group_charges[g.id];return <p key={g.id}>{g.name}: {used ? `${used.cpu_millis}/${g.limit.cpu_millis} millicores, ${used.ram_mib}/${g.limit.ram_mib} MiB, ${Number.isFinite(used.disk_mib) ? `${used.disk_mib} MiB disk against ${g.limit.disk_mib || "no additional"} group ceiling` : "disk charge unavailable"}, ${used.runners}/${g.limit.runners} slots charged/limit` : 'charge unavailable'}. {view.group_scheduling===true && !g.parent_id && <>Priority {g.priority??0} · weight {g.weight||'default'}. </>}Global, host and pool limits also apply.</p>;})}
    {view.group_scheduling===true && <p>Higher group priority goes first. Jobs waiting 30 minutes take precedence when they fit. Set a positive group weight to share capacity across groups before comparing repositories. A weight of 2 targets twice the share of 1 at equal priority. With all weights at zero, repositories compete directly. Otherwise zero uses weight 1. Subgroups inherit their parent’s scheduling policy.</p>}
    <h4>Draft groups</h4>
    {groups.map((g,i)=><fieldset key={g.id}><legend>Group {i+1}</legend>
      {g.parent_id ? <p>Operator-managed scaling group within <strong>{groups.find(parent=>parent.id===g.parent_id)?.name}</strong>. Group ID <code>{g.id}</code>. Include the commissioned server for each selected pool. Membership can move once the affected pool’s charges clear.</p>
        : commissioned && <p>Commissioned group ID <code>{g.id}</code></p>}
      <label>Group name<input required value={g.name} onChange={e=>set(i,{name:e.target.value})}/></label>
      {!g.parent_id && view.group_scheduling===true && [['priority','Group scheduling priority'],['weight','Group fairness weight']].map(([field,label])=>
        <label key={field}>{label}<input type="number" required min="0" max="1000000" step="1" value={g[field]??0} onChange={e=>set(i,{[field]:e.target.value===''?'':Number(e.target.value)})}/></label>)}
      {[['cpu_millis','CPU ceiling (millicores)'],['ram_mib','RAM ceiling (MiB)'],['disk_mib','Disk ceiling (MiB)'],['runners','Runner slot ceiling']].map(([k,label])=><label key={k}>{label}<input type="number" min="0" step="1" required value={g.limit[k]??0} onChange={e=>set(i,{limit:{...g.limit,[k]:e.target.value===''?'':Number(e.target.value)}})}/></label>)}
      {(view.eligible_profiles?.length || Object.keys(g.profile_limits||{}).length) > 0 && <fieldset><legend>Runner limits by size</legend>
        <p>Leave a size blank to use the overall group limit. Zero pauses new runners of that size.</p>
        {[...new Set([...(view.eligible_profiles||[]), ...Object.keys(g.profile_limits||{})])].sort().map(name=><label key={name}>{name} runner limit<input type="number" min="0" max="1000000" step="1" value={Object.hasOwn(g.profile_limits||{},name)?g.profile_limits[name]:''} onChange={e=>{
          const limits={...g.profile_limits};
          if (e.target.value==='') delete limits[name]; else limits[name]=Number(e.target.value);
          set(i,{profile_limits:limits});
        }}/></label>)}
      </fieldset>}
      <p>Eligible servers</p>{(g.parent_id ? groups.find(row=>row.id===g.parent_id).hosts : view.eligible_hosts).map(h=>pick(i,g,'hosts',h,'Server '+h))}
      {(!commissioned || g.parent_id) && <SelectedPools group={g} groups={groups} repositories={repos} saved={savedPolicy} change={(pools,added)=>{onAssigned?.(added);set(i,{pools});}}/>}
      <p>Member repositories or pools</p>{eligibleRows(g).filter(r=>r.id).map(r=><div key={r.id}>{pick(i,g,'repositories',r.id,'All pools of '+r.id,r.pools.length!==repos.find(row=>row.id===r.id).pools.length)}{r.pools.filter(p=>p.id).map(p=>pick(i,g,'pools',p.id,'Pool '+p.id))}</div>)}
      <button type="button" disabled={(commissioned && !g.parent_id && (g.repositories.length>0 || g.pools.length>0)) || groups.some(row=>row.parent_id===g.id)} onClick={()=>change(groups.filter(x=>x.id!==g.id))}>Remove group from draft</button>
      {commissioned && !g.parent_id && <button type="button" onClick={()=>addGroup(g)}>Add scaling group</button>}
    </fieldset>)}
    <button type="button" disabled={commissioned} onClick={()=>addGroup(null)}>Add server group</button>
  </section>;
}

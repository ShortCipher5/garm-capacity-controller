import React,{useState} from "react";
import {routes,dimensions} from "./operations.js";
import {profileBottleneck} from "./server-rehearsal.js";

const values=(cpu_millis,ram_mib,disk_mib,runners)=>({cpu_millis,ram_mib,disk_mib,runners});
const physical=dimensions.slice(0,3);
const vector=v=>dimensions.map(k=>v?.[k]??"—").join(" / ");
const count=n=>Number.isSafeInteger(n)&&n>=0;
const examples=[
  {id:"Atlas · 4 CPU",detected:values(4000,12288,32768),budget:values(4000,8192,16384,3),
    allocated:values(0,0,0,0),free:20480,inodes:94000,slots:[3,2,0]},
  {id:"Birch · 12 CPU",detected:values(12000,16384,98304),budget:values(10000,12288,65536,8),
    allocated:values(2000,4096,8192,1),free:61440,inodes:76000,slots:[3,2,1]},
];
const samples=[1,2,4].map((n,i)=>({name:["Small","Medium","Heavy"][i],size:values(n*1000,n*2048,n*4096,1)}));

function inventory(host){
  const disk=host.diskRows?.length===1?host.diskRows[0]:null;
  const usable=host.observation_fresh&&disk?.state==="current";
  return {...host,free:usable?Number(disk.availableBytes/1048576n):null,inodes:usable?disk.availableInodes:null};
}

export function worksheet(host,profiles,extra,counts){
  if(!count(host.free)||host.inodes==null||!(host.inodes>0)||!count(extra)||
    !dimensions.every(k=>count(host.allocated?.[k])&&count(host.budget?.[k]))||
    !physical.every(k=>count(host.detected?.[k])&&host.detected[k]>0)||
    !host.budget.disk_mib)return null;
  const before={};
  for(const k of dimensions)before[k]=Math.max(0,Math.min(host.budget[k],host.detected[k]??host.budget[k])-host.allocated[k]);
  before.disk_mib=Math.min(before.disk_mib,host.free);
  const after={...before,ram_mib:Math.max(0,before.ram_mib-extra)};
  const left={...after};
  const rows=profiles.map(({name,size,slots},i)=>{
    const original=profileBottleneck(before,size),draft=profileBottleneck(after,size);
    const fit=profileBottleneck(left,size);
    const requested=counts[i]??0;
    const possible=fit&&count(slots)?Math.min(fit.count,slots):null;
    const valid=count(requested)&&(!requested||possible!==null&&requested<=possible);
    if(valid&&requested)for(const k of dimensions)left[k]-=size[k]*requested;
    return {name,original,draft,slots,possible,valid};
  });
  return {before,after,rows,left:rows.every(r=>r.valid)?left:null};
}

export function Worksheet({host,profiles,initial=0}){
  const [reserve,set]=useState(String(initial)),[mix,choose]=useState([]);
  const result=worksheet(host,profiles,reserve===""?null:Number(reserve),mix);
  const describe=fit=>fit?fit.count+" · "+fit.axes.join(" + "):"unknown";
  return <article className="card">
    <h3>{host.id}</h3>
    <p>{host.slots?"Fictional inventory · 30 seconds old":host.observed_at?"Observed "+host.observed_at+" · "+(host.observation_fresh?"current":"stale"):"Observation unavailable"}</p>
    <p>mCPU / RAM MiB / disk MiB / slots</p>
    <p>Detected {vector(host.detected)} · configured {vector(host.budget)}</p>
    <p>Outside budget {physical.map(k=>count(host.detected?.[k])&&count(host.budget?.[k])&&host.budget[k]>0?Math.max(0,host.detected[k]-host.budget[k]):"—").join(" / ")} · charged {vector(host.allocated)}</p>
    <p>Runner storage free {host.free??"unknown"} MiB · inodes {host.inodes?.toString()??"unknown"}</p>
    <label>Additional RAM reserve in MiB <input type="number" min="0" value={reserve} onChange={e=>set(e.target.value)}/></label>
    {!result?<p>Fit unknown. Check detected totals, a bounded disk budget, charges, a single fresh runner filesystem and free inodes.</p>:<>
      <p>Remaining {vector(result.before)} → {vector(result.after)}</p>
      <div className="table-wrap"><table>
        <thead><tr>{["Profile or pool","Physical before","Physical after","Route bound","Remaining fit","Plan"].map(k=><th key={k}>{k}</th>)}</tr></thead>
        <tbody>{result.rows.map((r,i)=><tr key={r.name}>
          <th>{r.name}</th><td>{describe(r.original)}</td><td>{describe(r.draft)}</td>
          <td>{r.slots??"unverified"}</td><td>{r.possible??"unknown"}</td>
          <td><input type="number" min="0" aria-label={"Plan "+r.name} value={mix[i]??0} onChange={e=>choose({...mix,[i]:Number(e.target.value)})}/>{!r.valid&&"Does not fit"}</td>
        </tr>)}</tbody>
      </table></div>
      <p>{result.left?"After selected mix "+vector(result.left):"Invalid mix. Reduce requests or verify each route."}</p>
    </>}
    <small>Physical fits are alternatives. The mix spends host resources once in row order. A route bound requires a separate commissioned scope. Verify shared ceilings, workflow approval and inode demand before placement. Preview only.</small>
  </article>;
}

export function ExampleWorksheet({index}){
  const host=examples[index];
  return <Worksheet host={host} initial={2048} profiles={samples.map((p,i)=>({...p,slots:host.slots[i]}))}/>;
}

export function CapacityWorksheet({data,hosts,scaling,scopes}){
  const [id,select]=useState("");
  const host=hosts.find(h=>h.id===id);
  const profiles=host?routes(data,scaling,hosts,Date.now()).filter(o=>o.id===id).map(o=>{
    const s=scopes?.revision===scaling?.broker_policy_revision&&scopes?.scopes?.find(s=>s.host===id&&
      s.repository_id===o.repo.repository_id&&s.pool_id===o.p.pool_id&&s.size_profile===o.p.size_profile&&o.groups.some(g=>g.id===s.group_id));
    return {name:(o.p.size_profile||"Unknown")+" · "+o.p.pool_id,size:{...o.p.size_profile_resources,runners:1},
      slots:!s?null:s.status!=="placements_enabled"?0:count(o.fit)?Math.min(s.max_runners,o.fit):null};
  }):[];
  return <details><summary>Compare reserves and commissioned slots</summary>
    <label>Current server<select value={id} onChange={e=>select(e.target.value)}><option value="">Fictional examples</option>
      {hosts.map(h=><option key={h.id}>{h.id}</option>)}</select></label>
    {id?host?<><Worksheet key={JSON.stringify([id,data.observed_at,profiles])} host={inventory(host)} profiles={profiles}/>
      {(!profiles.length||!scopes)&&<p>Load scaling limits and commissioned pools at the same revision. No additional capacity verified.</p>}</>:<p>Server unavailable. Refresh inventory.</p>:
      <><p>Example sizes use 1, 2 or 4 cores, 2 GiB RAM and 4 GiB disk per core and one slot each.</p><ExampleWorksheet index={0}/><ExampleWorksheet index={1}/></>}
  </details>;
}

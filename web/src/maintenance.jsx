import React from "react";
import {OperatorConsole} from "./operator-console.jsx";

const actions={
 paused:["drain","cancel"],draining:["drain","verify","cancel"],verified:["verify","handoff","cancel"],
 maintenance:["revalidate"],revalidated:["revalidate","return"]
};
const names={drain:"Check drain",verify:"Verify cleanup",handoff:"Disable for maintenance",revalidate:"Revalidate host",return:"Return to service",cancel:"Cancel and leave paused"};

function Schedule({modes,run}){
 return <form onSubmit={e=>{
   e.preventDefault();
   const data=new FormData(e.currentTarget);
   run({action:"preview",hosts:data.getAll("host").sort(),start:new Date(String(data.get("start"))).toISOString(),end:new Date(String(data.get("end"))).toISOString()});
 }}>
   <p>Select up to 16 enabled hosts. The handoff window uses your local time. Approval pauses new admissions immediately.</p>
   {Object.entries(modes).map(([host,mode])=><label key={host}><input type="checkbox" name="host" value={host} disabled={mode!=="enabled"}/>{host} · {mode}</label>)}
   <label>From<input required name="start" type="datetime-local"/></label>
   <label>Until<input required name="end" type="datetime-local"/></label>
   <button>Preview impact</button>
 </form>
}

function Plan({v,run}){
 const [discarded,discard]=React.useState(null);
 const m=v.current,p=v.preview===discarded?null:v.preview,steps=actions[m.state],selection=p||v.blocked||(steps&&m);
 return <>
  {!steps&&<fieldset disabled={!!p}><Schedule modes={v.modes} run={run}/></fieldset>}
  {p&&<button onClick={()=>discard(p)}>Edit hosts or window</button>}
  {selection&&<>
   <h2>{selection.hosts.join(", ")} · {v.blocked?"Blocked":p?"Preview":m.state}</h2>
   <p>{selection.start} to {selection.end}</p>
   {v.blocked&&<p role="alert">Pause blocked. Every affected workflow and size needs a verified alternative outside the selection. Review the rows below and change the selection.</p>}
   <p>Inventory epoch {v.inventory_epoch} · ledger revision {v.audit_head}. Each remaining route fits independently at this snapshot. Shared capacity can change.</p>
   <table><thead><tr><th>Repository / pool</th><th>Workflow / size</th><th>Remaining host / pool</th></tr></thead>
    <tbody>{v.routes?.map(r=><tr key={r.pool+r.workflow}><td>{r.repository} / {r.pool}</td><td>{r.workflow} / {r.profile}
     <div>{r.resources?.runners===1?`${r.resources.cpu_millis} mCPU · ${r.resources.ram_mib} MiB RAM · ${r.resources.disk_mib} MiB disk`:"Size unverified"}</div></td><td>{r.remaining?.join(", ")||"None verified"}</td></tr>)}</tbody>
   </table>
   <h3>Selected and competing charges</h3>
   {v.charges?.map(c=><p key={c.kind+c.id}>{selection.hosts.includes(c.host)?"Selected":"Competing"} · {c.host} · {c.pool} · {c.kind} · {c.stage||c.state} · {c.evidence}</p>)||"No current charges"}
   <p>Pausing still permits idle runners to receive work. Wait for the original job and stock removal. Never force removal.</p>
   {p&&<button onClick={()=>run({action:"pause",hosts:p.hosts,start:p.start,end:p.end,review:p.review})}>Approve and pause {p.hosts.join(", ")}</button>}
   {steps&&<>
    <p>Last recorded check at {m.at} · {m.charges} charges {m.epoch>0&&<>· {m.stock} stock rows · {m.native} outstanding generations</>}</p>
    <p role="status">{m.blocker}</p>
    {steps.map(action=><button key={action} onClick={()=>run({action,review:m.operation})}>{names[action]}</button>)}
   </>}
  </>}
  {v.fleet_ready===false&&<p role="status">Fleet admission remains held. Local verification cannot lift a grant pause or resolve incomplete fleet inventory. Review fleet readiness separately.</p>}
  <h2>Recent changes</h2>
  {v.history?.map(r=><details key={r.operation}><summary>{r.at} · {r.hosts.join(", ")} · {r.action} → {r.state}</summary><p>{r.blocker}</p><code>{r.operation}</code></details>)}
 </>
}
export default function Maintenance(){
 return <OperatorConsole title="Server maintenance" path="maintenance">{({view},run)=><Plan v={view} run={run}/>}</OperatorConsole>
}

import React,{useState} from "react";
import {OperatorConsole} from "./operator-console.jsx";
import {operationID,downloadJSON} from "./control.js";
import {usePage} from "./page.jsx";

function Owner({x,v,run}){
 const [outcome,choose]=useState("completed"),[sig,paste]=useState("");
 const p=v.Current;
 const body={Plan:p.ID,Version:v.Version,Target:x.ID};
 async function exportItem(){
  const result=await run();
  const current=result?.view.Current;
  const target=result?.view.Targets.find(t=>t.ID===x.ID);
  if(!current||!target||result.view.Version!==v.Version||target?.OwnerKey!==x.OwnerKey||target.Reason||result.view.Revision!==p.Applied||current.Paused||current.Cancelled)return;
  downloadJSON("owner-review",{site:p.Site,generation:p.Generation,revision:p.Applied,plan:p.ID,field:p.Field,target:x.ID,value:x.After,operation:x.Operation,attempt:x.Attempt,challenges:x.Challenges});
 }
 if(x.Owner==="unknown")return <>
 <p>Unconfirmed. Reconcile the same operation with the owner. Never repeat an uncertain step.</p>
 <button disabled={p.Paused||p.Cancelled||p.Applied!==v.Revision} onClick={exportItem}>Recheck and export owner handoff</button>
 <details><summary>Receipt challenges</summary><pre>{JSON.stringify(x.Challenges,null,2)}</pre></details>
 <label>Authoritative outcome<select value={outcome} onChange={e=>choose(e.target.value)}>{Object.keys(x.Challenges).map(k=><option key={k}>{k}</option>)}</select></label>
 <label>Owner signature in hex<input value={sig} onChange={e=>paste(e.target.value)}/></label>
 <button disabled={!/^[a-f0-9]{128}$/.test(sig)} onClick={()=>run({...body,action:"receipt",Signature:sig,Outcome:outcome})}>Verify and record</button>
 </>;
 if(x.Owner==="pending"||x.Owner==="retry_safe")return <button disabled={p.Paused||p.Cancelled||p.Applied!==v.Revision||p.Items.some(i=>i.Owner==="unknown")} onClick={()=>run({...body,action:"handoff"})}>Reserve one owner handoff</button>;
 return x.Receipt?<details><summary>Verified receipt</summary><code>{x.Receipt}</code></details>:null;
}
function targetType(id){
 if(id.startsWith("host/"))return "hosts";
 if(id.startsWith("group/"))return "groups";
 return "repositories";
}
function templateFor(type){
 return JSON.stringify({TargetType:type,Field:type==="hosts"?"runners":"weight",Value:2,Overrides:{},OwnerStep:false},null,2);
}
function Batch({v,run}){
 const [kind,changeKind]=useState("repositories");
 const host=kind==="hosts";
 const [filter,search]=useState(""),[ids,select]=useState([]),[frozen,freeze]=useState(null);
 const [text,edit]=useState(()=>templateFor("repositories"));
 const [error,say]=useState("");
 const chosen=v.Targets?.filter(t=>ids.includes(t.ID))||[];
 const [rows,nav]=usePage((v.Targets||[]).filter(t=>targetType(t.ID)===kind&&[t.ID,...t.Hosts||[],...t.Pools||[]].some(s=>s.includes(filter))),kind,kind+":"+filter,20);
 function switchKind(next){
  select([]);search("");freeze(null);say("");changeKind(next);edit(templateFor(next));
 }
 const p=v.Current;
 const pending=p?.Items.some(x=>["pending","unknown","retry_safe"].includes(x.Owner));
 async function preview(action){
  try{
   say("");
   const now=await run();
   if(!now||now.view.Site!==v.Site||now.view.generation!==v.generation||now.view.Revision!==v.Revision||now.view.Version!==v.Version){say("State changed. Reselect against the latest inventory.");freeze(null);return}
   const body={action,Plan:operationID(),Site:v.Site,Version:v.Version,Revision:v.Revision,Targets:ids,Template:action==="apply"?JSON.parse(text):{}};
   if(action==="apply"&&((body.Template?.TargetType??"repositories")!==kind||!(host?["runners"]:["weight","priority"]).includes(body.Template?.Field)||(kind!=="repositories"&&body.Template.OwnerStep))){
    say("Choose a field and owner option supported by this target type.");return;
   }
   const r=await run(body);
   freeze(r?.view.Preview?body:null);
  }catch{say("Check the template syntax.")}
 }
 const proposal=v.Preview;
 async function save(){
  try{
   const t=JSON.parse(text);
   const current=await run();
   if((t.TargetType??"repositories")===kind&&current?.view.Version===v.Version&&current.view.Revision===v.Revision&&current.view.Site===v.Site&&current.view.generation===v.generation&&
    Object.keys(t.Overrides||{}).every(id=>ids.includes(id)&&current.view.Targets?.some(x=>x.ID===id&&!x.Reason)))downloadJSON("preference-template",t);
   else say("Check access, revision and selected override IDs before export.");
  }catch{say("Check the template syntax.")}
 }
 return <>
 {p&&<section><h2>Last plan · {p.Field}</h2><code>{p.ID}</code>
 <p>{p.At} · {p.Cancelled?"Cancelled":p.Paused?"Paused":pending?"Owner review pending":"Settled"} · current revision {v.Revision===p.Applied?"matches":"changed"}</p>
 {pending&&!p.Cancelled&&<>{[p.Paused?"resume":"pause","cancel"].map(action=><button key={action} onClick={()=>run({action,Plan:p.ID,Version:v.Version})}>{action} undispatched work</button>)}</>}
 {p.Items.map(x=><article key={x.ID}><strong>{x.ID} · {x.Before} → {x.After}</strong>
 <p>Ledger {x.Ledger} {x.Reason} · owner {x.Owner} · operation {x.Operation}</p>
 <Owner x={x} v={v} run={run}/></article>)}
 {!pending&&<button onClick={()=>preview("rollback")}>Review forward rollback of last plan</button>}
 </section>}
 {!pending&&(!frozen||!proposal)&&<>
 <h2>Select up to 32 {kind}</h2>
 <label>Target type<select value={kind} onChange={e=>switchKind(e.target.value)}>
 <option value="repositories">Repositories</option><option value="groups">Server groups</option><option value="hosts">Hosts</option>
 </select></label>
 <label>Filter by target ID, pool or host<input value={filter} onChange={e=>search(e.target.value)}/></label>
 <p>{ids.length} selected. {(host?["RunnerLimit"]:["Weight","Priority"]).map(k=>(k==="RunnerLimit"?"Runner limit":k)+" "+(new Set(chosen.map(t=>t[k])).size>1?"mixed":chosen[0]?.[k]??"—")).join(" · ")}</p>
 {nav}
 {rows.map(t=><label key={t.ID}><input type="checkbox" checked={ids.includes(t.ID)} disabled={!ids.includes(t.ID)&&ids.length>=32} onChange={e=>select(e.target.checked?[...ids,t.ID]:ids.filter(i=>i!==t.ID))}/>{t.ID} · {host?"runner limit "+(t.RunnerLimit??"unavailable"):"weight "+t.Weight+" · priority "+t.Priority} · {t.Allocated} charged {t.Reason}</label>)}
 {!rows.length&&<p>No matching {kind} in this view.</p>}
 <p>{host?"Use runners to lower host slot limits. Existing charges remain protected.":kind==="groups"?"Set weight or priority for outer groups. Subdivisions inherit ranking.":"Set weight or priority. OwnerStep requests an independent handoff per eligible repository."} Overrides map exact selected IDs to values. Changing target type resets this template and selection.</p>
 <textarea aria-label="Batch template" rows={8} value={text} onChange={e=>edit(e.target.value)}/>
 <button onClick={save}>Save template</button>
 <button disabled={!ids.length} onClick={()=>preview("apply")}>Recheck and freeze selection</button>
 </>}
 <p role="status">{error}</p>
 {frozen&&proposal&&<section><h2>Review {proposal.Field} · {v.Eligible} of {proposal.Items.length} compatible</h2>
 <p>Site {v.Site} · generation {v.generation} · revision {v.Revision}. Only compatible ledger fields commit together. External handoffs are independent. A forward rollback excludes changed fields.</p>
 {proposal.Items.map(x=><article key={x.ID}><strong>{x.ID} · {x.Before} → {x.After} · {x.Reason||x.Ledger}</strong>
 <p>Hosts {x.Hosts?.join(", ")} · pools {x.Pools?.join(", ")} · charged {x.Allocated} · owner {x.Owner}</p></article>)}
 {v.Queue&&<details><summary>Queue model · {v.Queue.coverage} · {v.Queue.retained_charges} retained charges</summary><pre>{JSON.stringify(v.Queue,null,2)}</pre></details>}
 <button onClick={()=>freeze(null)}>Release selection</button>
 {v.Eligible>0&&<button disabled={Date.parse(proposal.Impact.valid_until)<=Date.now()} onClick={async()=>{await run({...frozen,operation:frozen.Plan,Impact:proposal.Impact,Review:proposal.Review});freeze(null);select([])}}>Apply compatible edits</button>}
 </section>}
 </>
}
export default function Bulk(){
 return <OperatorConsole path="bulk" title="Batch scheduling preferences">{({view},run)=><Batch v={view} run={run}/>}</OperatorConsole>
}

import React from "react";
import {OperatorConsole} from "./operator-console.jsx";

const budget=b=>b&&[b.runners+" slots",b.cpu_millis+" mCPU",b.ram_mib+" MiB RAM",b.disk_mib+" MiB disk"].join(" · ");
function usage(loans,id,role){
 const totals={cpu_millis:0n,ram_mib:0n,disk_mib:0n,runners:0n};
 for(const l of loans||[]) if(l[role]===id){
  for(const k of Object.keys(totals)) totals[k]+=BigInt(l.size[k])*BigInt(l.resource_seconds_multiplier);
 }
 return [totals.runners+" runner-s",totals.cpu_millis+" mCPU-s",totals.ram_mib+" RAM MiB-s",totals.disk_mib+" disk MiB-s"].join(" · ");
}
function Shares({sharing}){
 const v=sharing.report,c=v.sharing;
 return <>
  <p>Revision {v.revision} · observed {v.observed_at} · refresh by {v.valid_until}</p>
  <p>Configure broker.sharing in <a href="/#fleet-document" target="_blank" rel="noreferrer">reviewed policy documents</a>. Only future openings can change. No expiry frees a runner.</p>
  {c?<section>
   <h2>{c.group} · {c.host}</h2>
   <p>Fleet {budget(v.fleet_budget)}</p><p>Host {budget(v.host_budget)}</p>
   <p>Burst duration {c.duration_seconds} s · rolling window {c.window_seconds} s · repayment order {v.repayment_order?.join(" → ")||"none"}</p>
   {Object.entries(c.repositories).map(([id,r])=>{
    const age=sharing.oldest_wait_seconds?.[id];
    return <article key={id}>
     <h3>{id}</h3><p>Borrowed · {usage(v.loans,id,"borrower")}</p><p>Lent · {usage(v.loans,id,"lender")}</p>
     <p>{v.charged[id]||0} charged · normal {r.normal} · protected {r.protected} · {r.lend?"lending allowed":"no lending"} · burst {r.max_burst} · hard maximum {v.hard_repository_limits[id]}</p>
     <p>Without lending · at most {v.without_lending_slots[id]} additional slots before other constraints. Oldest observed queue age {age??"unknown"} s {age>=1800&&" · aging priority"}</p>
    </article>
   })}
   <details><summary>Without lending · one new opening per candidate</summary><pre>{JSON.stringify(v.without_lending_by_pool,null,2)}</pre></details>
   <details><summary>Group, subdivision, profile and pool ceilings</summary><pre>{JSON.stringify({groups:v.groups,pools:v.pool_limits},null,2)}</pre></details>
  </section>:<p>Lending disabled. Retained loan history remains visible.</p>}
  <h2>Borrowed and lent resources</h2><p>Totals cover all outstanding loans and up to 256 recent returns.</p>
  {(v.loans||[]).map((l,i)=><article key={i}>
   <p>{l.lender} → {l.borrower} · {l.host} · pool {l.pool} · revision {l.revision}</p>
   <p>{l.returned?"Verified return":l.expires*1000<Date.now()?"Expired · still charged":"Charged"} · {new Date(l.started*1000).toLocaleString()} · burst ends {new Date(l.expires*1000).toLocaleString()}</p>
   <p>{l.resource_seconds_multiplier} s × {budget(l.size)}</p>
  </article>)}
  <h2>Recent unresolved refusals</h2>
  {(v.denials||[]).map(d=><p key={d.request_key}>{d.observed_at} · {d.pool} · {d.reason}</p>)}
 </>
}
export default function Sharing(){
 return <OperatorConsole title="Repository shares" path="sharing">{({view})=><Shares sharing={view.sharing}/>}</OperatorConsole>
}

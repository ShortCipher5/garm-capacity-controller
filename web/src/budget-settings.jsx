import React,{useState} from "react";
import {OperatorConsole} from "./operator-console.jsx";

const empty={version:1,price_source:"approved-rate-card",currency:"USD",utc_offset_minutes:0,allocation:"slot_hour",price_valid_until:"",host_micros_per_slot_hour:{},monthly_micros:{},warning_percent:80,enforce:false,unknown_price:"report"};
function Editor({v,run}){
 const [body,edit]=useState(JSON.stringify(v.current.version_id?v.current.policy:empty,null,2));
 const [pin,review]=useState(null),[error,say]=useState("");
 async function submit(confirm){
  try{
   const policy=JSON.parse(body);
   say("");
   const r=await run({policy,...(confirm?{review:pin}:{})});
   review(r?.view.review||null);
  }catch{say("Check the price document syntax.")}
 }
 return <>
 <p>One currency unit is 1,000,000 micros. Keys in monthly_micros use repository/ID and group/ID. Use a public price source label and a UTC expiry. Currency and month offset remain fixed after first approval.</p>
 <p>Current rate version {v.current.version_id||"none"}. To correct a superseded version, copy its policy and set correct_version to its version ID. Change only source and rates.</p>
 <textarea aria-label="Price document" rows={20} value={body} onChange={e=>{edit(e.target.value);review(null)}}/>
 <p role="status">{error}</p>
 {pin?<section><h2>Review before approval</h2>
 <pre>{JSON.stringify(JSON.parse(body),null,2)}</pre>
 <p>{JSON.parse(body).correct_version?"Restates historical prices and spend.":JSON.parse(body).enforce?"New growth requires known prices and sufficient allowance for every active slot through month end. Existing work continues.":"Reporting only. Financial limits do not gate new slots."}</p>
 <button onClick={()=>submit(true)}>Approve reviewed version</button>
 </section>:<button onClick={()=>submit(false)}>Validate and review</button>}
 <details><summary>Price versions and corrections</summary><pre>{JSON.stringify(v.history,null,2)}</pre></details>
 <a href="/#chargeback" target="_blank" rel="noreferrer">Monthly chargeback</a>
 </>
}
export default function Settings(){
 return <OperatorConsole path="budget-settings" title="Price and budget settings">{({view},run)=><Editor key={view.history?.length||0} v={view} run={run}/>}</OperatorConsole>
}

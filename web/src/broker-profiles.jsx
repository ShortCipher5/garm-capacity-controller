import React, {useState,useRef,useEffect} from 'react';
import {eligibleMappingSizes,registerPoolMapping,validMappingSize} from './broker-profiles-client.js';
import {saveFleetChange} from './fleet-policy-client.js';
import {PolicyReceipt,pendingPolicyRequest,rememberPolicyRequest,newFleetOperationID} from './policy-receipt.jsx';

const receiptScope = "fleet-mapping";

export function PoolMappings({readMappings,readProfiles,fleetGeneration}) {
 const [pending,setPending] = useState(()=>pendingPolicyRequest(receiptScope));
 const [view,setView]=useState(null),[sizes,setSizes]=useState([]),[recipe,setRecipe]=useState(''),[size,setSize]=useState(''),[review,setReview]=useState(null),[busy,setBusy]=useState(false),[blocked,setBlocked]=useState(true),[message,setMessage]=useState('');
 const active=useRef(null),alive=useRef(true),token=useRef(null);
 useEffect(()=>{alive.current=true;return()=>{alive.current=false;active.current?.abort();if(token.current)token.current.value='';};},[]);
 async function load(){
  if(active.current||!readMappings||!readProfiles)return;
  const c=new AbortController();active.current=c;setBusy(true);setBlocked(true);setReview(null);setMessage('');setView(null);setSizes([]);
  try {const [v,s]=await Promise.all([readMappings(),readProfiles({reader:"mapping"})]);if(alive.current&&!c.signal.aborted){setView(v);setSizes(s.profiles);setRecipe('');setSize('');setBlocked(false);}}
  catch {if(alive.current)setMessage('Could not load current mappings and sizes. Reload before editing.');}
  finally {active.current=null;if(alive.current)setBusy(false);}
 }
 async function save(e){
  e.preventDefault();if(active.current||!review||blocked)return;
  const secret=token.current?.value||'';if(token.current)token.current.value='';
  if(!/^[a-f0-9]{64}$/.test(secret)){setMessage('Enter the separate 64-character management token.');return;}
  const c=new AbortController();active.current=c;setBusy(true);setBlocked(true);const timer=setTimeout(()=>c.abort(),15000);
  try {
   if (fleetGeneration) {
    const mapping = {recipe_revision:review.recipe_revision,recipe:review.recipe,size_profile:review.size_profile,expected_sequence:review.expected_sequence,resources:review.resources};
    rememberPolicyRequest(review.operationId,receiptScope);
    setPending(review.operationId);
    const receipt = await saveFleetChange(secret,fleetGeneration,{pool_mapping:mapping},{operationId:review.operationId,signal:c.signal});
    rememberPolicyRequest("",receiptScope);
    if (alive.current) {
     setPending("");
     setMessage(`The writer recorded the pool mapping at audit event ${receipt.audit_sequence}. Reload to view the new revision.`);
    }
   } else {
    const result=await registerPoolMapping(secret,review,{signal:c.signal});
    if (alive.current) setMessage(review.purpose==="prepare_first_birth" ? "First-birth receipt "+result.receipt_sha256+" recorded. Reload to inspect its activation document." : "Immutable mapping recorded. Reload before another edit.");
   }
  }
  catch(error){
   if (fleetGeneration && !error.operationId) {
    rememberPolicyRequest("",receiptScope);
    if (alive.current) setPending("");
   }
   if(alive.current)setMessage(error.message);
  }
  finally{clearTimeout(timer);active.current=null;if(alive.current){setBusy(false);setReview(null);}}
 }
 const choice = view?.recipes.find(r=>r.id===recipe);
 const eligible = eligibleMappingSizes(sizes,choice,fleetGeneration);
 const selected = eligible.find(p=>p.name===size);
 function prepare(){if(!selected||!choice)return;const resources={cpu_millis:selected.cpu_millis,ram_mib:selected.ram_mib,disk_mib:selected.disk_mib,runners:1};if(!validMappingSize(resources))return;setReview({operationId:fleetGeneration ? newFleetOperationID() : undefined,recipe,purpose:choice.purpose,host:choice.host,group:choice.group,repository:choice.repository,recipe_revision:choice.revision,pool:choice.pool,size_profile:size,expected_sequence:view.profiles.find(p=>p.pool===choice.pool)?.sequence||0,resources});setMessage('');}
 return <div className="card"><h3>Pool runner-size mappings</h3>
 <p>{fleetGeneration ? "Choose a commissioned runner size for future grants in this pool. The writer checks the current stock pool, native policy and retained charges before saving." : "Bind a saved runner size to a deployment-configured pool template and enrolled native hosts."}</p>
 <button type="button" disabled={busy||!readMappings} onClick={load}>Load mappings and saved sizes</button>
 {view&&<><ul>{view.profiles.map(p=><li key={p.pool}>Pool {p.pool}: {p.size_profile}, {p.resources.cpu_millis/1000} vCPU / {p.resources.ram_mib} MiB RAM / {p.resources.disk_mib} MiB disk. Hosts: {p.hosts.join(', ')}. Revision {p.sequence}.</li>)}</ul>
 {view.birth_scopes?.map(b=><details key={b.receipt_sha256}><summary>First-birth activation document · {b.scope.host} · {b.scope.pool_id}</summary><p>Include this complete original document in the separately authorized writer activation under <code>birth_scopes</code>.</p><pre>{JSON.stringify(b,null,2)}</pre></details>)}
 {!view.profiles.length&&<p>No immutable pool mappings recorded.</p>}
 {!view.writes_enabled&&<p>Registration unavailable: an operator must configure private registration recipes and enable separate management access. No browser endpoint or credential upload is accepted.</p>}
 <fieldset disabled={busy||blocked||!view.writes_enabled||!!review}>
 <label>Configured pool template<select value={recipe} onChange={e=>{setRecipe(e.target.value);setSize("");}}><option value="">Choose template</option>{view.recipes.map(r=><option key={r.id} value={r.id}>{r.id} · {r.pool}</option>)}</select></label>
 <label>Saved runner size<select value={size} onChange={e=>setSize(e.target.value)}><option value="">Choose size</option>{eligible.map(p=><option key={p.name} value={p.name}>{p.name} · {p.cpu_millis/1000} vCPU / {p.ram_mib} MiB RAM / {p.disk_mib} MiB disk</option>)}</select></label>
 <p>Mapping requires positive bounded disk. Editing or deleting a saved size does not alter existing frozen mappings. Register a new revision to adopt a changed size.</p>
 <button type="button" disabled={!selected||!choice} onClick={prepare}>{choice?.purpose==="prepare_first_birth"?"Review first-birth scope":"Review mapping"}</button></fieldset>
 {review&&<form onSubmit={save}>{review.purpose==="prepare_first_birth" ? <p>Prepare a first generation on {review.host} for repository <code>{review.repository}</code>, pool <code>{review.pool}</code> and group <code>{review.group}</code>. The writer will require this signed host and stock receipt before it can reserve {review.size_profile} ({review.resources.cpu_millis/1000} vCPU, {review.resources.ram_mib} MiB RAM, {review.resources.disk_mib} MiB disk).</p> : <p>Record {review.size_profile} for template {review.recipe}: {review.resources.cpu_millis/1000} vCPU, {review.resources.ram_mib} MiB RAM, {review.resources.disk_mib} MiB disk. Replace revision {review.expected_sequence}. {fleetGeneration ? "The pool must have zero retained charges." : "The writer verifies fresh stock ownership and native policy."}</p>}{review.operationId && <p>Original policy request ID <code>{review.operationId}</code></p>}<label>Separate management token<input ref={token} type="password" autoComplete="off" disabled={busy}/></label><button type="submit" disabled={busy}>{review.purpose==="prepare_first_birth"?"Prepare first-birth scope":"Record mapping"}</button><button type="button" disabled={busy} onClick={()=>{if(token.current)token.current.value='';setReview(null);}}>Cancel</button></form>}
 </>}{fleetGeneration>0 && <PolicyReceipt generation={fleetGeneration} kind="remap_active_pool_profile" pending={pending} onConfirmed={id=>{
  if (id===pending) rememberPolicyRequest("",receiptScope);
 }}/>}
 {message&&<p role="status">{message}</p>}</div>;
}

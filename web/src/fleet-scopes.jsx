import React, {useEffect, useRef, useState} from "react";
import {saveFleetChange} from "./fleet-policy-client.js";
import {scopeStatus} from "./fleet-scopes.js";
import {newFleetOperationID, pendingPolicyRequest, PolicyReceipt, rememberPolicyRequest} from "./policy-receipt.jsx";
import {FleetScopeDetachment, FleetScopeEnrollment} from "./fleet-scope-expansion.jsx";

const receiptScope = "fleet-enable-pool";

function NativeStockHandoff({scope}) {
  return <p>After the writer enables first-generation capacity, the GARM administrator enables native pool <code>{scope.pool_id}</code> in repository <code>{scope.repository_id}</code> with minimum idle runners set to 0. The writer verifies the enabled pool and queued job before reserving capacity.</p>;
}

export function FleetScopes({onReadback, read, generation, readMappings, readProfiles, readPolicy, onChanged}) {
  const [view,setLocalView] = useState(null), [review,setReview] = useState(null);
  const [limit,setLimit] = useState("1"), [busy,setBusy] = useState(false), [message,setMessage] = useState("");
  const [pending,setPending] = useState(()=>pendingPolicyRequest(receiptScope));
  const token = useRef(null), active = useRef(null);
  useEffect(()=>()=>{active.current?.abort(); active.current=null;},[]);

  function setView(next) {
    setLocalView(next);
    onReadback?.(next);
  }

  async function load() {
    if (active.current) return;
    const op=new AbortController();
    active.current=op;
    const timer=setTimeout(()=>op.abort(),15000);
    setBusy(true);setView(null);setReview(null);setMessage("");
    try {
      const next=await read({signal:op.signal});
      if (active.current!==op) return;
      if (op.signal.aborted || (generation && next.generation!==generation)) throw new Error("Writer generation changed. Reconnect to the fleet.");
      setView(next);
    } catch(err) {if (active.current===op) setMessage(err.message || "Scope read unavailable.");}
    finally {clearTimeout(timer);if(active.current===op) {active.current=null;setBusy(false);}}
  }

  async function apply(event) {
    event.preventDefault();
    if(active.current || pending || !review || !generation || view?.generation!==generation) return;
    const max=Number(limit), credential=token.current?.value || "";
    if (!Number.isSafeInteger(max)||max<1||max>review.max_runners) return;
    const input = new FormData(event.currentTarget).get("reason");
    const reason = typeof input === "string" ? input.trim() : "";
    if (!reason || !/^[a-f0-9]{64}$/.test(credential)) {setMessage("Enter an audit reason and the management token.");return;}
    token.current.value="";
    const {host,group_id,repository_id,pool_id,review_sha256}=review;
    const scope_change={host,group_id,repository_id,pool_id,revision:view.revision,max_runners:max,review_sha256,reason};
    const op=new AbortController(), operationId=newFleetOperationID();
    active.current=op;
    const timer=setTimeout(()=>op.abort(),15000);
    setBusy(true);setMessage("");
    rememberPolicyRequest(operationId,receiptScope);setPending(operationId);
    try {
      const receipt=await saveFleetChange(credential,generation,{scope_change},{operationId,signal:op.signal});
      if (active.current!==op) return;
      rememberPolicyRequest("",receiptScope);setPending("");
      setMessage((review.birth_receipt_sha256 ? "First-generation reservation enabled. Writer audit event " : "Pool capacity enabled. Writer audit event ")+receipt.audit_sequence+". Reload the scopes to see current limits.");
    } catch(err) {
      if (active.current!==op) return;
      if (!err.operationId) {rememberPolicyRequest("",receiptScope);setPending("");}
      setMessage(err.message || "Check the original scope change receipt.");
    } finally {
      clearTimeout(timer);
      if(active.current===op){active.current=null;setBusy(false);setView(null);setReview(null);}
    }
  }

  return <section id="commissioned-pools" aria-label="Commissioned pools">
    <h3>Commissioned pools</h3>
    <button className="quiet" type="button" disabled={busy} onClick={load}>Load commissioned pools</button>
    {view && (view.scopes.length ? <div className="table-wrap"><table>
      <thead><tr><th>Server / group</th><th>Repository / pool</th><th>Profile</th><th>Pool limit</th><th>Status</th></tr></thead>
      <tbody>{view.scopes.map(s=><tr key={JSON.stringify([s.host,s.group_id,s.repository_id,s.pool_id])}>
        <td>{s.host}<br/>{s.group_id}</td><td>{s.repository_id}<br/>{s.pool_id}</td><td>{s.size_profile || "Unavailable"}</td><td>{s.pool_limit}</td>
        <td>{scopeStatus[s.status]} {generation && !pending && ["ready_to_enable","ready_to_enable_first_birth"].includes(s.status) && <button type="button" className="quiet" onClick={()=>{setReview(s);setLimit("1");setMessage("");}}>{s.birth_receipt_sha256?"Review first-generation capacity":"Review pool capacity"}</button>}{s.status==="first_birth_enabled" && <NativeStockHandoff scope={s}/>}
          {generation && <FleetScopeDetachment scope={s} generation={generation} revision={view.revision} onChanged={async(msg)=>{setView(null);setReview(null);if(msg)setMessage(msg);await onChanged?.();}} />}
        </td>
      </tr>)}</tbody>
    </table></div> : <p>No commissioned pools.</p>)}
    {generation && <FleetScopeEnrollment generation={generation} scopes={view?.scopes || []} readMappings={readMappings} readProfiles={readProfiles} readPolicy={readPolicy} onChanged={async(msg)=>{setView(null);setReview(null);if(msg)setMessage(msg);await onChanged?.();}} />}
    {review && <form aria-label="Enable commissioned pool" onSubmit={apply}>
      <p>{review.birth_receipt_sha256?"Reserve a first generation for pool":"Enable placements for pool"} <code>{review.pool_id}</code> in repository <code>{review.repository_id}</code> on {review.host}, group <code>{review.group_id}</code>, using profile {review.size_profile}.</p>
      {review.birth_receipt_sha256 && <NativeStockHandoff scope={review}/>}
      <p>Current pool limit {review.pool_limit}. Policy ceiling for this change {review.max_runners}.
        {" "}Repository runner limit after this change: {review.repository_limit || Number(limit) || 0} (currently {review.repository_limit}).</p>
      <details><summary>Enrollment receipts</summary><p>Writer activation {review.activation_sequence}</p>{review.birth_receipt_sha256 ? <p>Prospective host receipt <code>{review.birth_receipt_sha256}</code>. Physical owner and profile registration follow measured first-generation creation.</p> : <p>Host binding {review.host_binding_sequence} · Owner binding {review.owner_binding_sequence} · Profile {review.profile_sequence}.</p>}</details>
      <label>New pool runner limit<input type="number" min="1" max={review.max_runners} required value={limit} onChange={e=>setLimit(e.target.value)}/></label>
      <label>Audit reason<input name="reason" required maxLength={240}/></label>
      <label>Management write token<input required type="password" ref={token} autoComplete="off" spellCheck={false}/></label>
      <button type="submit" disabled={busy}>{review.birth_receipt_sha256?"Enable first-generation reservation":"Enable pool placements"}</button>
      <button type="button" className="quiet" disabled={busy} onClick={()=>setReview(null)}>Cancel</button>
    </form>}
    {message && <p role="status" aria-label="Pool capacity status">{message}</p>}
    {pending && generation && <PolicyReceipt generation={generation} kind="enable_commissioned_pool" pending={pending} onConfirmed={id=>{
      if(id===pending){rememberPolicyRequest("",receiptScope);setPending("");setView(null);setReview(null);setMessage("Original pool change verified. Reload commissioned pools.");}
    }}/>}
  </section>;
}

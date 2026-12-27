import React,{useEffect,useRef,useState} from "react";

const action={
  expired:"Hold affected services. Review offline renewal with the custodian.",
  renew_soon:"Schedule a renewal window and review all dependent roles.",
  not_yet_valid:"Verify clocks and the approved validity window before use.",
  missing:"Restore the approved public role inventory.",
  unreadable:"Check the timer account and owner-only file permissions.",
  invalid:"Review the public certificate encoding with the custodian.",
  identity_mismatch:"Reconcile the independently approved role and issuer.",
  unavailable:"Obtain fresh signed evidence.",
  current:"Review again at the next scheduled observation."
};
const alias=x=>typeof x==="string" && /^[a-z][a-z0-9_-]{0,47}$/.test(x);
function review(v){
  if(!["not_configured","verified","invalid","unavailable","unsigned"].includes(v?.provenance) ||
    !["fresh","stale","future","unknown"].includes(v.freshness) || !Number.isFinite(Date.parse(v.checked_at))) throw Error();
  if(v.provenance==="not_configured")return v;
  if(!alias(v.source)||!Array.isArray(v.entries)||!v.entries.length||v.entries.length>512 ||
    (v.freshness==="fresh" && (v.provenance!=="verified" || !Number.isFinite(Date.parse(v.refresh_by)))) ||
    v.entries.some(e=>![e?.role?.issuer,e?.role?.service,e?.role?.name].every(alias) ||
      !Object.hasOwn(action,e.status) || ![undefined,"verified","invalid","unavailable"].includes(e.issuer_status) ||
      (e.affected_by && !e.affected_by.every(alias))))throw Error();
  return v;
}

export function CertificateHealth({read}){
  const [view,setView]=useState(null),[status,setStatus]=useState("");
  const pending=useRef(null);
  useEffect(()=>()=>pending.current?.abort(),[]);
  useEffect(()=>{
    if(!view?.refresh_by)return;
    const expire=()=>{setView(null);setStatus("Review expired. Read the latest certificate report.");};
    const check=()=>{if(Date.now()>=view.deadline)expire();};
    const timer=setTimeout(expire,Math.max(0,view.deadline-Date.now()));
    document.addEventListener("visibilitychange",check);
    return ()=>{clearTimeout(timer);document.removeEventListener("visibilitychange",check);};
  },[view]);
  async function load(){
    pending.current?.abort();
    const call=pending.current=new AbortController();
    const started=Date.now();
    setView(null);setStatus("Reading…");
    try{
      const v=review(await read("certificate-health",{}, {signal:call.signal}));
      if(call.signal.aborted)return;
      const deadline=started+(Date.parse(v.refresh_by)-Date.parse(v.checked_at));
      if(v.freshness==="fresh" && deadline<=Date.now())throw Error();
      setView({...v,deadline});setStatus("");
    }catch{
      if(!call.signal.aborted)setStatus("Certificate evidence unavailable. Ask the custodian to check the local report.");
    }
  }
  const affected=view?.entries?.filter(e=>e.status!=="current"||e.issuer_status!=="verified"||e.affected_by?.length);
  return <section id="trust" className="card">
    <h2>Certificate coverage</h2>
    <p>Review public validity and issuer evidence. Renewal approval and key custody stay with the operator.</p>
    <button onClick={load}>Read certificate report</button>
    <p role="status">{status}</p>
    {view?.provenance==="not_configured" && <p>No approved certificate source configured.</p>}
    {view?.entries && <>
      <p>{view.source} · signature {view.provenance} · observation {view.freshness}
        {view.observed_at && " · "+new Date(view.observed_at).toLocaleString()}</p>
      {view.freshness!=="fresh" ? <p role="alert">Coverage unknown. Check the source, clock, signing pin and timer. Unsigned CLI output cannot establish coverage.</p> :
        <p>{affected.length} of {view.entries.length} roles need review · warning window {view.warn_seconds/3600} hours</p>}
      <div style={{overflowX:"auto"}}><table>
        <thead><tr><th>Issuer</th><th>Role · service</th><th>Validity</th><th>Issuer check</th><th>Next step</th></tr></thead>
        <tbody>{view.entries.map(e=><tr key={e.role.name}>
          <td>{e.role.issuer}</td><td>{e.role.name} · {e.role.service}</td>
          <td>{e.status.replaceAll("_"," ")}{e.expires_at && " · "+new Date(e.expires_at).toLocaleString()}</td>
          <td>{e.issuer_status||"unknown"}{e.affected_by && " · review "+e.affected_by.join(", ")}</td>
          <td>{e.status==="current" && (e.affected_by?.length||e.issuer_status!=="verified") ?
            "Verify the affected issuer chain before use." : action[e.status]}</td>
        </tr>)}</tbody>
      </table></div>
      <details><summary>Review a renewal</summary><ol>
        <li>Confirm the signed inventory, issuer dependencies and affected service owners before selecting a window.</li>
        <li>For a valid writer-only rotation, pause grants, reconcile originals and review the generation handover. Preserve outstanding charges.</li>
        <li>For expired or paired roles, keep services stopped and ask the custodian to verify eligibility for the dormant procedure. Escalate used or uncertain installations.</li>
        <li>After independent approval and application, collect a new signed report. Confirm generation pins and service trust separately before any restart.</li>
      </ol></details>
    </>}
  </section>;
}

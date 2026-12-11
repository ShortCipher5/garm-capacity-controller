import React,{useEffect,useRef,useState} from "react";

const idPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const fleetID = /^[0-9a-f]{64}$/;
const storageKey = scope => "garm.pending-policy-change."+scope;

export function newFleetOperationID() {
  return Array.from(crypto.getRandomValues(new Uint8Array(32)), byte=>byte.toString(16).padStart(2,"0")).join("");
}

export function rememberPolicyRequest(id,scope="gateway") {
  try {
    if (id) window.sessionStorage.setItem(storageKey(scope), id);
    else window.sessionStorage.removeItem(storageKey(scope));
  } catch { /* The visible review still provides the original ID. */ }
}

export function pendingPolicyRequest(scope="gateway") {
  try {
    const saved = window.sessionStorage.getItem(storageKey(scope));
    return (scope==="gateway" ? idPattern : fleetID).test(saved) ? saved : "";
  } catch { return ""; }
}

export function PolicyReceipt({pending, onConfirmed, generation, kind}) {
  const pattern = generation ? fleetID : idPattern;
  const [input,setInput] = useState(pending);
  const [receipt,setReceipt] = useState(null);
  const [message,setMessage] = useState("");
  const [busy,setBusy] = useState(false);
  const token = useRef(null), active = useRef(null);
  useEffect(()=>{setInput(pending);setReceipt(null);setMessage("");},[pending]);
  useEffect(()=>()=>active.current?.abort(),[]);
  async function check(event) {
    event.preventDefault();
    if (active.current || !pattern.test(input)) return;
    const credential = token.current.value;
    token.current.value = "";
    const controller = new AbortController();
    active.current = controller;
    const deadline = setTimeout(()=>controller.abort(),10000);
    setBusy(true);setReceipt(null);setMessage("");
    try {
      const path = generation ? "/admin/api/v1/fleet-policy/receipts/" : "/admin/api/v1/policy/receipts/";
      const response = await fetch(path+input, {
        method:"GET",headers:{Authorization:"Bearer "+credential,Accept:"application/json"},
        credentials:generation ? "same-origin" : "omit",redirect:"error",cache:"no-store",signal:controller.signal,
      });
      if(response.status===403) throw new Error("Management authorization rejected.");
      if(response.status===404) throw new Error("No matching committed receipt found. Refresh the snapshot and check again before making a change.");
      const value = response.ok && await response.json();
      if (generation) {
        if (value?.generation!==generation || value.operation_id!==input || value.kind!==kind || !Number.isSafeInteger(value.audit_sequence) || value.audit_sequence<1)
          throw new Error("Original writer receipt did not match this operator change.");
      } else if (value?.change?.request_id!==input || typeof value.change.action!=="string" || typeof value.change.target!=="string" ||
          !/^[0-9a-f]{64}$/.test(value.change.revision) || !/^[0-9a-f]{64}$/.test(value.result_revision) ||
          !Number.isFinite(Date.parse(value.recorded_at))) throw new Error("Original receipt could not be verified.");
      setReceipt(value);
      onConfirmed(input);
    } catch(err) {
      setMessage(err instanceof Error ? err.message : "Original receipt unavailable. Check again.");
    } finally {clearTimeout(deadline);active.current=null;setBusy(false);}
  }
  return <details open={pending ? true : undefined}>
    <summary>Recover a reviewed policy change</summary>
    <form onSubmit={check}>
      <label>Original policy request ID<input value={input} onChange={event=>{setInput(event.target.value.trim());setReceipt(null);}} pattern={pattern.source} required disabled={busy}/></label>
      <label>Receipt management token<input ref={token} type="password" autoComplete="off" required disabled={busy}/></label>
      <button type="submit" className="quiet" disabled={busy || !pattern.test(input)}>Check original policy receipt</button>
    </form>
    {receipt && generation && <p role="status">The active writer recorded request <code>{receipt.operation_id}</code> in generation {receipt.generation}, audit event {receipt.audit_sequence}. Refresh current settings to inspect the result.</p>}
    {receipt && !generation && <p role="status">Recorded {new Date(receipt.recorded_at).toLocaleString()} · {receipt.change.action} · {receipt.change.target || "Global budget"}.
      {receipt.change.mode && <> Mode at commit: {receipt.change.mode}.</>}
      {receipt.change.budget && <> Budget at commit: {receipt.change.budget.cpu_millis} millicores, {receipt.change.budget.ram_mib} MiB memory, {receipt.change.budget.disk_mib || 0} MiB disk, {receipt.change.budget.runners} runners.</>}
      {" "}Original request <code>{receipt.change.request_id}</code>. Refresh the snapshot for current settings.</p>}
    {message && <p role="status">{message}</p>}
  </details>;
}

import {TraceLink} from "./trace-link.jsx";
import React, {useEffect, useRef, useState} from "react";
import {ReportChanged} from "./client.js";
import {downloadHistory} from "./comparisons.js";

const states = ["held","conflict","ownership","missing","provisioning","retiring","active","accounted","reserved","granted","preparing","prepared","withdrawing","creating","running","idle","deleting","failed","unknown","orphan","overhead"];
const count = n => Number.isSafeInteger(n) && n>=0;
const dimensions = ["cpu_millis","ram_mib","disk_mib","runners"];
const validSize = r => dimensions.every(k=>count(r?.[k]));
const stamp = value => Number.isFinite(Date.parse(value));
const size = r => `${r.runners} slots · ${r.cpu_millis} mCPU · ${r.ram_mib} MiB RAM · ${r.disk_mib} MiB disk`;
function age(since, now) {
  const seconds=Math.floor((Date.parse(now)-Date.parse(since))/1000);
  if (!count(seconds)) return "Age unknown";
  if (seconds<60) return seconds+"s";
  if (seconds<3600) return Math.floor(seconds/60)+"m";
  return Math.floor(seconds/3600)+"h "+Math.floor(seconds%3600/60)+"m";
}

function validate(v, offset, revision) {
  if (!stamp(v?.observed_at) || typeof v.ready!=="boolean" || !/^[a-f0-9]{64}$/.test(v.revision) ||
    (revision && v.revision!==revision) || v.offset!==offset || !validSize(v.total) ||
    ![v.matches,v.unknown,v.missing_age,v.unmatched_lanes].every(count) || v.unknown>v.matches || v.missing_age>v.matches ||
    !Array.isArray(v.rows) || v.rows.length!==Math.min(25,v.matches-offset) ||
    v.rows.some(c=>!validSize(c?.resources) || !/^[a-f0-9]{64}$/.test(c.id) || !states.includes(c.state) ||
      ![c.host,c.kind,c.condition,c.stage,c.owner,c.evidence].every(x=>typeof x==="string" && x.length>0)) ||
    !Array.isArray(v.recent) || v.recent.length>10 || v.recent.some(r=>!stamp(r?.at) || !/^reconciliation_(started|completed|incarnation_conflict)$/.test(r.kind))) {
    throw Error("Invalid charge report");
  }
  return v;
}

function diagnostics(v) {
  const resources = r => Object.fromEntries(dimensions.map(k=>[k,r[k]]));
  return {schema:"allocation-diagnostics/v1",observed_at:v.observed_at,offset:v.offset,matches:v.matches,
    unknown:v.unknown,missing_age:v.missing_age,unmatched_lanes:v.unmatched_lanes,total:resources(v.total),
    recent:v.recent.map(({kind,at})=>({kind,at})),
    rows:v.rows.map(({kind,id,state,condition,stage,since,resources:r})=>
      ({kind,reference:id.slice(0,12),state,condition,stage,since,resources:resources(r)}))};
}

function Charge({row:c,now}) {
  const l=c.lane;
  const refs={"Charge":c.id,"Lane":c.lane_id,"Request":l?.request_key,"Stock or ledger request":c.request,
    "Grant":c.grant,"Operation":l?.reservation_operation,"Allocation":l?.allocation_sha256,"Original":l?.original_sha256};
  return <article className="card">
    <h3>{c.host} · {c.pool || "Host overhead"} · {c.condition}</h3>
    <p>{c.kind} · {c.state} · {size(c.resources)}</p>
    <p>Last recorded stage <strong>{c.stage}</strong> · {age(c.since,now)} {c.since && "from "+new Date(c.since).toLocaleString()}</p>
    {l && <p>Repository {l.repository_id} · Workflow {l.workflow_id} · Job {l.job_id} · {l.attempt ?
      "Run "+l.run_id+" attempt "+l.attempt+" · runner "+l.runner_id : "Attempt unconfirmed"}{l.cancelled && " · cancelled, still charged"}</p>}
    <p><strong>{c.owner}</strong> · {c.evidence}</p>
    {(l?.request_key || c.kind==="reservation") && <TraceLink query={{request:l?.request_key||c.request}}/>}
    <details><summary>Original identifiers · {c.id.slice(0,12)}</summary>
      {Object.entries(refs).map(([key,value])=>value && <p key={key}>{key} <code style={{overflowWrap:"anywhere"}}>{value}</code></p>)}
    </details>
  </article>;
}

export function Outstanding({read,hosts}) {
  const [view,setView]=useState(null), [busy,setBusy]=useState(false), [error,setError]=useState("");
  const pending=useRef(null);
  useEffect(()=>()=>pending.current?.abort(),[]);
  async function load(filters,offset=0,revision="") {
    pending.current?.abort();
    const request=pending.current=new AbortController();
    setBusy(true);setView(null);setError("");
    try {
      const result=validate(await read("outstanding",{...filters,offset:String(offset),revision},{signal:request.signal}),offset,revision);
      if (!request.signal.aborted) setView({...result,filters});
    } catch(e) {
      if (!request.signal.aborted) setError(e instanceof ReportChanged ?
        "The ledger changed. Search again to start with fresh totals." :
        "Allocation evidence unavailable. Check the filters and refresh. Keep charges in place.");
    } finally {
      if (!request.signal.aborted) setBusy(false);
    }
  }
  return <section id="outstanding" className="card">
    <h2>Reconcile outstanding allocations</h2>
    <p>Includes older charges outside the receipt window. Time, cancellation and missing observations never free capacity.</p>
    <form className="host-filter" onSubmit={e=>{e.preventDefault();load(Object.fromEntries(new FormData(e.currentTarget)));}}
      onChange={()=>{pending.current?.abort();setBusy(false);setError("");setView(null);}}>
      <label>Exact ID or digest <input name="identity" pattern="[A-Za-z0-9_.:\-]*" maxLength="128" placeholder="Job, original or pool"/></label>
      <label>Host <select name="host"><option value="">All hosts</option>{hosts.map(h=><option key={h.id}>{h.id}</option>)}</select></label>
      <label>State <select name="state"><option value="">All states</option>{states.map(s=><option key={s}>{s}</option>)}</select></label>
      <label>Order <select name="sort">{["severity","age","cpu","ram","disk","runners"].map(s=><option key={s}>{s}</option>)}</select></label>
      <button type="submit" disabled={busy}>{busy?"Reading…":"Search ledger"}</button>
    </form>
    {error && <p role="alert">{error}</p>}
    {view && <>
      <p role="status">{view.matches} allocations · {size(view.total)} · {view.unknown} unresolved · {view.missing_age} without reliable age</p>
      <p>Read {new Date(view.observed_at).toLocaleString()} · {view.ready?"Ledger barrier ready":"Barrier incomplete. Verify inventory before acting."}</p>
      {view.unmatched_lanes>0 && <p role="alert">Incomplete fleet coverage · {view.unmatched_lanes} consumed lanes could not be linked. Their provenance remains unresolved.</p>}
      <details><summary>Recent fleet reconciliation records · independent of filters</summary>
        <p>These records cannot establish an individual release.</p>
        {view.recent.map(r=><p key={r.sequence}>#{r.sequence} · {r.kind} · {new Date(r.at).toLocaleString()}</p>)}
        {!view.recent.length && <p>No reconciliation recorded.</p>}
      </details>
      <button onClick={()=>downloadHistory("allocation-diagnostics.json",diagnostics(view))}>Export redacted page</button>
      {view.rows.map(c=><Charge key={c.kind+c.id} row={c} now={view.observed_at}/>)}
      <button disabled={!view.offset} onClick={()=>load(view.filters,view.offset-25,view.revision)}>Previous</button>
      <span> {view.matches?view.offset+1:0}–{view.offset+view.rows.length} of {view.matches} </span>
      <button disabled={view.offset+25>=view.matches} onClick={()=>load(view.filters,view.offset+25,view.revision)}>Next</button>
    </>}
  </section>;
}

import React, {useEffect,useRef,useState} from "react";
export function RepositoryCandidates({read}) {
  const [rows,setRows]=useState(null), [selected,setSelected]=useState(""), [message,setMessage]=useState("");
  const [busy,setBusy]=useState(false), live=useRef(null);
  useEffect(()=>()=>{live.current?.abort();live.current=null;},[read]);
  async function load() {
    if(live.current || typeof read!=="function")return;
    const ctrl=new AbortController();live.current=ctrl;setBusy(true);setMessage("");setSelected("");setRows(null);
    try { const list=await read({signal:ctrl.signal});if(!ctrl.signal.aborted)setRows(list); }
    catch {if(!ctrl.signal.aborted)setMessage("Repository discovery unavailable. Check the installation token, organization scope and GitHub rate limit.");}
    finally {if(live.current===ctrl){live.current=null;setBusy(false);}}
  }
  const item=rows?.find(r=>r.github_id===selected);
  return <section className="card" aria-label="GitHub repository onboarding"><h3>Link a GitHub repository</h3>
    <p>Discover repositories visible to the configured GitHub App. This step does not register repositories, create webhooks or allocate runners.</p>
    <button type="button" disabled={busy||!read} onClick={load}>{busy?"Reading installation…":"Discover GitHub repositories"}</button>
    {message && <p role="status">{message}</p>}
    {rows && (rows.length ? <label>GitHub repository<select value={selected} onChange={e=>setSelected(e.target.value)}><option value="">Choose a repository</option>{rows.map(r=><option key={r.github_id} value={r.github_id}>{r.owner}/{r.name}</option>)}</select></label>
    : <p>No matching repositories returned. Check repository access in the existing GitHub App installation.</p>)}
    {item && <div aria-label="Repository registration review"><h4>{item.owner}/{item.name}</h4><p>Immutable GitHub repository ID: {item.github_id}</p><p>Discovery only. GARM registration, pool attachment and live scaling are not enabled here.</p></div>}
  </section>;
}

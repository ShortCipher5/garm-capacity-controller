import React, {useEffect,useRef,useState} from "react";
export function RepositoryCandidates({read}) {
  const [rows,setRows]=useState(null), [selected,setSelected]=useState(""), [message,setMessage]=useState("");
  const [review,setReview]=useState(null), [busy,setBusy]=useState(false), live=useRef(null);
  useEffect(()=>{setRows(null);setReview(null);setSelected("");setMessage("");setBusy(false);return ()=>{live.current?.abort();live.current=null;};},[read]);
  async function load(id) {
    if(live.current || typeof read!=="function")return;
    const ctrl=new AbortController();live.current=ctrl;setBusy(true);setMessage("");setReview(null);
    if (!id) {setSelected("");setRows(null);}
    try {
      const result=await read({signal:ctrl.signal,...(id?{reviewID:id}:{})});
      if(!ctrl.signal.aborted){if(id)setReview(result);else setRows(result);}
    } catch {if(!ctrl.signal.aborted)setMessage(id?"Could not verify this repository. Refresh discovery and check the current GitHub App grant.":"Repository discovery unavailable. Check the installation token, organization scope and GitHub rate limit.");}
    finally {if(live.current===ctrl){live.current=null;setBusy(false);}}
  }
  const item=rows?.find(r=>r.github_id===selected);
  return <section className="card" aria-label="GitHub repository onboarding"><h3>Link a GitHub repository</h3>
    <p>Discover repositories visible to the configured GitHub App. This step does not register repositories, create webhooks or allocate runners.</p>
    <button type="button" disabled={busy||!read} onClick={()=>load()}>{busy?"Reading installation…":"Discover GitHub repositories"}</button>
    {message && <p role="status">{message}</p>}
    {rows && (rows.length ? <label>GitHub repository<select disabled={busy} value={selected} onChange={e=>{setSelected(e.target.value);setReview(null);setMessage("");}}><option value="">Choose a repository</option>{rows.map(r=><option key={r.github_id} value={r.github_id}>{r.owner}/{r.name}</option>)}</select></label>
    : <p>No matching repositories returned. Check repository access in the existing GitHub App installation.</p>)}
    {item && <div aria-label="Repository registration review"><h4>{review?review.owner:item.owner}/{review?review.name:item.name}</h4><p>Immutable GitHub repository ID: {item.github_id}</p>
      <button type="button" disabled={busy} onClick={()=>load(item.github_id)}>Verify current repository access</button>
      {review && <p role="status">Verified repository and owner ID {review.github_owner_id}. {review.archived||review.disabled?"Repository is archived or disabled. Do not stage a runner pool.":"Repository is not archived or disabled. Webhook and GARM write permissions are not verified."}</p>}
      <p>Discovery only. GARM registration, pool attachment and live scaling are not enabled here.</p></div>}
  </section>;
}

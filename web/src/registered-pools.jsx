import React, {useEffect, useRef, useState} from "react";

export function RegisteredPools({read, policy, onAdd, disabled}) {
  const [settings,setSettings] = useState(null);
  const [filter,setFilter] = useState("");
  const [selected,setSelected] = useState("");
  const [poolIDs,setPoolIDs] = useState([]);
  const [status,setStatus] = useState("");
  const [loading,setLoading] = useState(false);
  const active = useRef(null);
  useEffect(() => () => active.current?.abort(), []);
  if (!read) return null;

  async function load() {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    const timeout = setTimeout(()=>controller.abort(),10000);
    setLoading(true);
    setSettings(null);
    setSelected("");
    setPoolIDs([]);
    try {
      const observed = await read({signal:controller.signal});
      if (controller.signal.aborted || !observed?.settings_available || observed.pending ||
          observed.write_blocked || !Array.isArray(observed.settings?.repositories) || !Array.isArray(observed.settings?.pools)) {
        throw new Error();
      }
      setSettings(observed.settings);
      setStatus(observed.settings.repositories.length ? "" : "No authorized repository registrations were returned.");
    } catch {
      setStatus("Current GARM registrations could not be verified. Check the connection and resolve pending changes before refreshing.");
    } finally {
      clearTimeout(timeout);
      active.current = null;
      setLoading(false);
    }
  }

  const repos = settings?.repositories.filter(repo => (repo.owner+"/"+repo.name+" "+repo.id).toLowerCase().includes(filter.toLowerCase().trim())) || [];
  const selectedRepo = repos.find(repo=>repo.id===selected);
  const existing = policy.repositories.find(repo=>repo.id===selected);
  const assigned = new Set(policy.repositories.flatMap(repo=>repo.pools.map(pool=>pool.id)));
  const pools = selectedRepo ? settings.pools.filter(pool=>pool.repo_id===selectedRepo.id) : [];
  const selectedPools = pools.filter(pool=>poolIDs.includes(pool.id) && !assigned.has(pool.id));

  function add() {
    if (!selectedRepo || (existing && !selectedPools.length)) return;
    const added = selectedPools.map(pool=>({id:pool.id,max_runners:0,warm_idle:0}));
    const repo = existing || {id:selectedRepo.id,weight:1,max_runners:0,pools:[]};
    const next = {...repo,pools:[...repo.pools,...added]};
    onAdd(existing ? policy.repositories.map(row=>row===existing ? next : row) : [...policy.repositories,next]);
    setStatus(`${selectedRepo.owner}/${selectedRepo.name} added to the policy draft. Review runner limits and assignments, then save.`);
    setPoolIDs([]);
  }

  return <div aria-label="Existing GARM registrations">
    <button type="button" disabled={disabled || loading} onClick={load}>{loading ? "Reading registrations…" : "Load registered repositories and pools"}</button>
    {status && <p role="status">{status}</p>}
    {settings?.repositories.length > 0 && <>
      <label>Find a registered repository<input type="search" value={filter} onChange={event=>{setFilter(event.target.value);setSelected("");setPoolIDs([]);}} /></label>
      <label>Registered repository<select value={selected} onChange={event=>{setSelected(event.target.value);setPoolIDs([]);}}>
        <option value="">Choose a repository</option>
        {repos.map(repo=><option key={repo.id} value={repo.id}>{repo.owner}/{repo.name} · {repo.id}</option>)}
      </select></label>
      {!repos.length && <p>No matching registrations.</p>}
      {selectedRepo && <fieldset disabled={disabled}>
        <legend>Pools for {selectedRepo.owner}/{selectedRepo.name}</legend>
        {pools.length ? pools.map(pool=><label key={pool.id}>
          <input type="checkbox" disabled={assigned.has(pool.id)} checked={assigned.has(pool.id) || poolIDs.includes(pool.id)}
            onChange={event=>setPoolIDs(ids=>event.target.checked ? [...ids,pool.id] : ids.filter(id=>id!==pool.id))}/>
          {pool.id} · {pool.provider_name} · {pool.enabled ? "enabled in GARM" : "disabled in GARM"}{assigned.has(pool.id) && " · already assigned"}
        </label>) : <p>No authorized pools were returned for this registration.</p>}
        <p>New entries start with a zero runner limit. Saving policy changes controller admission. GARM continues to own its registration, credentials and running jobs.</p>
        <button type="button" disabled={existing && !selectedPools.length} onClick={add}>Add selection to policy draft</button>
      </fieldset>}
    </>}
  </div>;
}

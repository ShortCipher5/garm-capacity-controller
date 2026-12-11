import { RunnerMix } from "./runner-mix.jsx";
import React, { useEffect, useRef, useState } from "react";
import { fetchProfiles, upsertProfile, deleteProfile, retireProfile, validateProfileInput } from "./profiles-client.js";

const sizeTemplates = [
  {name:"small", cpu_millis:1000, ram_mib:2048, disk_mib:10240},
  {name:"medium", cpu_millis:2000, ram_mib:4096, disk_mib:20480},
  {name:"heavy", cpu_millis:4000, ram_mib:8192, disk_mib:40960},
];
const fmt = (n) => n.toLocaleString();
const date = (value) => new Date(value).toLocaleString();
export function ProfileEstimates({ estimates }) {
  if (!Array.isArray(estimates) || estimates.length === 0)
    return <span className="muted">No enabled hosts — estimates cover enabled hosts only.</span>;
  return (
    <ul className="estimate-list">
      {estimates.map((entry) => (
        <li key={entry.host}>
          ~{fmt(entry.estimate)} runners fit on {entry.host}
          {entry.estimate === 0 ? " (no remaining budget)" : ""}
        </li>
      ))}
    </ul>
  );
}
export function Profiles({ readProfiles, readMix, hosts, managementEnabled, fleetGeneration }) {
  const [view, setView] = useState(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState(null); // null | {name, cpu_millis, ram_mib, disk_mib} (name "" = create)
  const [confirming, setConfirming] = useState("");
  const [retiring, setRetiring] = useState("");
  const [retireReason, setRetireReason] = useState("");
  const canManage = managementEnabled === true || Number.isSafeInteger(fleetGeneration) && fleetGeneration > 0;
  const capability = useRef(canManage), activeWrite = useRef(null), capabilityEpoch = useRef(0);
  if (capability.current !== canManage) capabilityEpoch.current++;
  capability.current = canManage;
  const mounted = useRef(true), generation = useRef(0), active = useRef(null), writeToken = useRef(null), deleteToken = useRef(null), retireToken = useRef(null);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; generation.current++; active.current?.abort(); if (writeToken.current) writeToken.current.value = ""; if (deleteToken.current) deleteToken.current.value = ""; if (retireToken.current) retireToken.current.value = ""; };
  }, []);
  useEffect(() => {
    if (canManage) return;
    if (activeWrite.current) {
      generation.current++;
      activeWrite.current.abort();
      if (active.current === activeWrite.current) active.current = null;
      activeWrite.current = null;
      setBusy(false);
      setMessage("Management became unavailable while a profile operation was pending. Its outcome may be unknown; refresh profiles before considering another change. No automatic retry was made.");
    }
    setEditing(null); setConfirming(""); setRetiring("");
    if (retireToken.current) retireToken.current.value = "";
    if (writeToken.current) writeToken.current.value = "";
    if (deleteToken.current) deleteToken.current.value = "";
  }, [canManage]);
  async function load() {
    if (active.current) return;
    const controller = new AbortController(); active.current = controller;
    const current = ++generation.current;
    const timeout = setTimeout(() => controller.abort(), 15000);
    setBusy(true); setMessage("");
    try {
      const next = await readProfiles({ signal: controller.signal });
      if (mounted.current && current === generation.current) setView(next);
    } catch (error) {
      if (mounted.current && current === generation.current) setMessage(error.message);
    } finally {
      clearTimeout(timeout); active.current = null;
      if (mounted.current && current === generation.current) setBusy(false);
    }
  }
  useEffect(() => { void load(); }, []);
  async function save(event) {
    event.preventDefault();
    if (active.current || !capability.current) return;
    const form = new FormData(event.currentTarget);
    const writeEpoch = capabilityEpoch.current;
    const credential = writeToken.current?.value || "";
    let profile;
    try {
      // Disabled fields (the immutable name on edit) drop out of FormData;
      // the reviewed edit target is the editing identity itself.
      profile = validateProfileInput({ name: form.get("name") ?? editing?.name, cpuVcpus: form.get("cpu"), ramMiB: form.get("ram"), diskMiB: form.get("disk") });
    } catch (error) { setMessage(error.message); return; }
    const controller = new AbortController(); active.current = controller; activeWrite.current = controller;
    const current = ++generation.current;
    const timeout = setTimeout(() => controller.abort(), 15000);
    setBusy(true); setMessage("");
    try {
      await upsertProfile(credential, profile, { signal: controller.signal, fleetGeneration, expectedUpdatedAt: view?.profiles.find(p => p.name === profile.name)?.updated_at });
      if (mounted.current && writeEpoch === capabilityEpoch.current && capability.current && current === generation.current) {
        active.current = null;
        activeWrite.current = null;
        clearTimeout(timeout);
        if (writeToken.current) writeToken.current.value = "";
        setEditing(null);
        await load();
        // load() clears status lines and bumps the generation guard at start,
        // so the confirmation renders unconditionally afterwards.
        if (mounted.current && writeEpoch === capabilityEpoch.current && capability.current) setMessage(`Runner-size profile ${profile.name} saved. Existing immutable pool mappings keep their captured size; register a new mapping revision to adopt this change.`);
      }
    } catch (error) {
      if (mounted.current && writeEpoch === capabilityEpoch.current && capability.current && current === generation.current) setMessage(error.message);
    } finally {
      clearTimeout(timeout);
      if (active.current === controller) active.current = null;
      if (activeWrite.current === controller) activeWrite.current = null;
      if (writeEpoch === capabilityEpoch.current && writeToken.current) writeToken.current.value = "";
      if (mounted.current && writeEpoch === capabilityEpoch.current && capability.current && current === generation.current) setBusy(false);
    }
  }
  async function remove(event) {
    event.preventDefault();
    if (active.current || !confirming || !capability.current) return;
    const writeEpoch = capabilityEpoch.current;
    const credential = deleteToken.current?.value || "";
    const controller = new AbortController(); active.current = controller; activeWrite.current = controller;
    const current = ++generation.current;
    const timeout = setTimeout(() => controller.abort(), 15000);
    setBusy(true); setMessage("");
    try {
      await deleteProfile(credential, confirming, { signal: controller.signal, fleetGeneration, expectedUpdatedAt: view?.profiles.find(p => p.name === confirming)?.updated_at });
      if (mounted.current && writeEpoch === capabilityEpoch.current && capability.current && current === generation.current) {
        const removed = confirming;
        active.current = null;
        activeWrite.current = null;
        clearTimeout(timeout);
        if (deleteToken.current) deleteToken.current.value = "";
        setConfirming("");
        await load();
        // load() clears status lines and bumps the generation guard at start,
        // so the confirmation renders unconditionally afterwards.
        if (mounted.current && writeEpoch === capabilityEpoch.current && capability.current) setMessage(`Runner-size profile ${removed} deleted. Existing immutable pool mappings keep their captured size. Legacy name-based policies may fail closed.`);
      }
    } catch (error) {
      if (mounted.current && writeEpoch === capabilityEpoch.current && capability.current && current === generation.current) setMessage(error.message);
    } finally {
      clearTimeout(timeout);
      if (active.current === controller) active.current = null;
      if (activeWrite.current === controller) activeWrite.current = null;
      if (writeEpoch === capabilityEpoch.current && deleteToken.current) deleteToken.current.value = "";
      if (mounted.current && writeEpoch === capabilityEpoch.current && capability.current && current === generation.current) setBusy(false);
    }
  }
  async function retire(event) {
    event.preventDefault();
    if (active.current || !retiring || !capability.current) return;
    const writeEpoch = capabilityEpoch.current;
    const credential = retireToken.current?.value || "";
    const controller = new AbortController(); active.current = controller; activeWrite.current = controller;
    const current = ++generation.current;
    const timeout = setTimeout(() => controller.abort(), 15000);
    setBusy(true); setMessage("");
    try {
      await retireProfile(credential, retiring, retireReason, { signal: controller.signal, fleetGeneration, expectedUpdatedAt: view?.profiles.find(p => p.name === retiring)?.updated_at });
      if (mounted.current && writeEpoch === capabilityEpoch.current && capability.current && current === generation.current) {
        const name = retiring;
        active.current = null; activeWrite.current = null; clearTimeout(timeout);
        if (retireToken.current) retireToken.current.value = "";
        setRetiring(""); setRetireReason("");
        await load();
        if (mounted.current && writeEpoch === capabilityEpoch.current && capability.current) {
          setMessage(`Runner-size profile ${name} retired. New pool mappings cannot select it; existing runners and immutable pool mappings remain unchanged.`);
        }
      }
    } catch (error) {
      if (mounted.current && writeEpoch === capabilityEpoch.current && capability.current && current === generation.current) setMessage(error.message);
    } finally {
      clearTimeout(timeout);
      if (active.current === controller) active.current = null;
      if (activeWrite.current === controller) activeWrite.current = null;
      if (writeEpoch === capabilityEpoch.current && retireToken.current) retireToken.current.value = "";
      if (mounted.current && writeEpoch === capabilityEpoch.current && capability.current && current === generation.current) setBusy(false);
    }
  }
  return (
    <section id="profiles">
      {readMix && <RunnerMix hosts={hosts} readMix={readMix} />}
      <div className="section-heading">
        <h2>Runner-size profiles <small>{view ? view.profiles.length : "…"}</small></h2>
        <span className="muted">Per-runner sizing used for host fit estimates</span>
      </div>
      <div className="card management" id="profile-management">
        <h2>Runner-size profile management</h2>
        <p>Saved sizes estimate how many runners fit each enabled host's remaining budget. Estimates use the same dimension math as pool admission; a zero disk size ignores the disk dimension.</p>
        <p className="muted">Immutable pool mappings are shown in Pools. They capture sizes at registration, so editing or deleting a size does not change their resources. Legacy name-based gateway policies remain separate and may fail closed after deletion.</p>
        {!canManage && <p>Profile management is disabled on this server; saved sizes remain available for read-only planning.</p>}
        <div className="profile-toolbar">
          <button className="quiet" type="button" disabled={busy} onClick={load}>{busy ? "Working…" : "Refresh profiles"}</button>
          {canManage && <button className="quiet" type="button" disabled={busy||!canManage} onClick={() => { if(!capability.current)return; setEditing({ name: "", cpu_millis: 0, ram_mib: 0, disk_mib: 0 }); setConfirming(""); setMessage(""); }}>New profile</button>}
        </div>
        {view && (
          view.profiles.length === 0 ? (
            <p className="empty">No runner-size profiles saved. Estimates need at least one profile.</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Profile</th><th>CPU</th><th>Memory</th><th>Disk</th><th>Fits on enabled hosts</th><th>Updated</th>{canManage && <th>Actions</th>}</tr>
                </thead>
                <tbody>
                  {view.profiles.map((profile) => (
                    <tr key={profile.name}>
                      <td>
                        <strong>{profile.name}</strong>
                        {profile.retired && <> <span className="pill amber">Retired</span></>}
                        {profile.retired_reason && <div className="muted">Retired: {profile.retired_reason}</div>}
                        {profile.referencing_pools?.length > 0 && <div className="muted">Referenced by pool(s): <code>{profile.referencing_pools.join(", ")}</code></div>}
                      </td>
                      <td>{fmt(profile.cpu_millis / 1000)} vCPU</td>
                      <td>{fmt(profile.ram_mib)} MiB</td>
                      <td>{profile.disk_mib === 0 ? "ignored" : `${fmt(profile.disk_mib)} MiB`}</td>
                      <td><ProfileEstimates estimates={profile.estimates} /></td>
                      <td className="muted">{date(profile.updated_at)}</td>
                      {canManage && <td>
                        <button className="quiet" type="button" disabled={busy} onClick={() => { if(!capability.current)return; setEditing(profile.retired ? {...profile,name:""} : profile); setConfirming(""); setRetiring(""); setMessage(""); }}>{profile.retired ? "Create new version" : "Edit"}</button>{" "}
                        {!profile.retired && (retiring === profile.name ? (
                          <form className="inline-confirm" onSubmit={retire}>
                            <label>Retire reason<input aria-label="Profile retire reason" value={retireReason} onChange={(e) => setRetireReason(e.target.value)} maxLength="256" required disabled={busy} placeholder="Stops new selections only" /></label>
                            <label>Management token<input aria-label="Retire management token" ref={retireToken} type="password" autoComplete="off" spellCheck={false} required disabled={busy} /></label>
                            <button className="primary" type="submit" disabled={busy}>{busy ? "Working…" : `Confirm retire ${profile.name}`}</button>
                            <button className="quiet" type="button" disabled={busy} onClick={() => { setRetiring(""); setRetireReason(""); if (retireToken.current) retireToken.current.value = ""; }}>Cancel</button>
                          </form>
                        ) : (
                          <><button className="quiet" type="button" disabled={busy} onClick={() => { if(!capability.current)return; setRetiring(profile.name); setConfirming(""); setEditing(null); setMessage(""); }}>Retire</button>{" "}</>
                        ))}
                        {!profile.retired && (confirming === profile.name ? (
                          <form className="inline-confirm" onSubmit={remove}>
                            <label>Deletion management token<input aria-label="Deletion management token" ref={deleteToken} type="password" autoComplete="off" spellCheck={false} required disabled={busy} /></label>
                            <button className="primary" type="submit" disabled={busy}>{busy ? "Working…" : `Confirm delete ${profile.name}`}</button>
                            <button className="quiet" type="button" disabled={busy} onClick={() => { setConfirming(""); if (deleteToken.current) deleteToken.current.value = ""; }}>Cancel</button>
                          </form>
                        ) : (
                          <button className="quiet" type="button" disabled={busy} onClick={() => { if(!capability.current)return; setConfirming(profile.name); setRetiring(""); setEditing(null); setMessage(""); }}>Delete</button>
                        ))}
                      </td>}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        )}
        {canManage && editing && (
          <form className="profile-form" key={editing.template || editing.name || "custom"} onSubmit={save}>
            <h3>{editing.name ? `Edit profile ${editing.name}` : "New runner-size profile"}</h3>
            {!editing.name && <label>Starting size<select aria-label="Starting size" value={editing.template || ""} onChange={e=>{
              const preset = sizeTemplates.find(p=>p.name===e.target.value);
              setEditing(preset ? {...preset, name:"", template:preset.name} : {name:"",cpu_millis:0,ram_mib:0,disk_mib:0});
            }}><option value="">Custom</option>{sizeTemplates.map(p=><option key={p.name} value={p.name}>{p.name} · {p.cpu_millis / 1000} vCPU · {p.ram_mib} MiB RAM</option>)}</select></label>}
            <label>Profile name
              <input aria-label="Profile name" name="name" defaultValue={editing.name || editing.template || ""} maxLength={64} required disabled={Boolean(editing.name)} title="1–64 lowercase letters, digits or hyphens" />
            </label>
            <div className="budget-fields">
              <label>CPU (vCPUs)<input aria-label="CPU (vCPUs)" name="cpu" type="number" min="1" max={Number.MAX_SAFE_INTEGER / 1000} step="1" defaultValue={editing.cpu_millis ? editing.cpu_millis / 1000 : ""} required /></label>
              <label>Memory (MiB)<input aria-label="Memory (MiB)" name="ram" type="number" min="1" max={Number.MAX_SAFE_INTEGER} step="1" defaultValue={editing.ram_mib || ""} required /></label>
              <label>Disk (MiB)<input aria-label="Disk (MiB)" name="disk" type="number" min="0" max={Number.MAX_SAFE_INTEGER} step="1" defaultValue={editing.disk_mib ?? 0} required /></label>
            </div>
            <label>Management write token<input aria-label="Profile management write token" ref={writeToken} type="password" autoComplete="off" spellCheck={false} required disabled={busy} /></label>
            <p className="muted">Used once and cleared on submission. Saving replaces the size for this name; it never changes pool policies.</p>
            <button className="primary" type="submit" disabled={busy}>{busy ? "Saving…" : "Save profile"}</button>
            <button className="quiet" type="button" disabled={busy} onClick={() => { setEditing(null); setMessage(""); }}>Cancel</button>
          </form>
        )}
        {message && <p role="status">{message}</p>}
      </div>
    </section>
  );
}

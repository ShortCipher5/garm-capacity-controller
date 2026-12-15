import { useState } from "react";
import { FairUseFields, FairReview } from "./fair-use.jsx";
import { templateImpact } from "./policy-templates.js";

const label = (name) => name === "fleet" ? "Fleet default" : "Class · " + name;

function Source({ host }) {
  if (!host.fair_use_parent) return <p>Independent server policy</p>;
  return <p>{host.fair_use_override ? "Local override of" : "Inheriting"} {label(host.fair_use_parent)}</p>;
}

export function ResourceFields({ selected, hosts, templates = {} }) {
  const [source, setSource] = useState("local");
  const [name, setName] = useState(selected?.fair_use_parent || "fleet");
  if (!selected) return null;
  const names = Object.keys(templates).sort();
  const parent = { id: "Template · " + (name || "New class"), fair_use: templates[name], template: true };
  return <>
    <Source host={selected}/>
    <label>Policy source
      <select name="resourceSource" value={source} onChange={e=>setSource(e.target.value)}>
        <option value="local">Edit this server only</option>
        <option value="inherit" disabled={!names.length}>Inherit, reset override or unlink</option>
        <option value="template">Manage fleet default and classes</option>
      </select>
    </label>
    {source === "local" && <>
      {selected.fair_use_parent && <p>Saving creates a full local override. Future parent edits will skip this server.</p>}
      <FairUseFields selected={selected} hosts={hosts}/>
    </>}
    {source === "inherit" && <label>Inherit complete resource policy
      <select name="parent" defaultValue={selected.fair_use_parent}>
        {names.map(key=><option value={key} key={key}>{label(key)}</option>)}
        {selected.fair_use_parent && <option value="">Unlink and keep current settings</option>}
      </select>
    </label>}
    {source === "template" && <>
      <p>Only servers explicitly linked to this policy inherit updates. Choosing a target server here does not link it. Use Inherit to link servers after saving.</p>
      <label>Shared resource policy
        <select name={name ? "parent" : "newClass"} value={name} onChange={e=>setName(e.target.value)}>
          <option value="fleet">Fleet default</option>
          {names.filter(key=>key!=="fleet").map(key=><option value={key} key={key}>{label(key)}</option>)}
          <option value="">Create a class</option>
        </select>
      </label>
      {!name && <label>Class name<input required name="parent" pattern="[a-z][a-z0-9_\-]{0,47}" maxLength={48} placeholder="shared-builders"/></label>}
      <FairUseFields key={name} selected={parent} hosts={[parent,...hosts]}/>
    </>}
  </>;
}

export function ResourceReview({ review, selected, hosts, templates = {} }) {
  const { action, parent, fair_use } = review;
  if (action === "fair_use_template") {
    const { affected, overrides } = templateImpact(hosts, parent);
    return <>
      <h4>{fair_use ? "Save" : "Delete"} {label(parent)}</h4>
      <p>Servers inheriting this edit · {affected.join(", ") || "None"}</p>
      <p>Local overrides left unchanged · {overrides.join(", ") || "None"}</p>
      <p>All other servers keep their current policies.</p>
      <FairReview before={templates[parent]} after={fair_use}/>
    </>;
  }
  if (!selected) return null;
  if (action === "host_fair_use_parent") return <>
    <Source host={selected}/>
    <p>{parent ? "Replace local settings and follow future edits to " + label(parent) : "Keep current settings as an independent copy."}</p>
    <FairReview host={selected} before={selected.fair_use} after={parent ? templates[parent] : selected.fair_use}/>
  </>;
  if (action === "host_fair_use") return <>
    {selected.fair_use_parent && <p>This local override stops inheritance from {label(selected.fair_use_parent)}.</p>}
    <FairReview host={selected} before={selected.fair_use} after={fair_use}/>
  </>;
  return null;
}

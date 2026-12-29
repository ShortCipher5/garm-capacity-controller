import React, {useState} from "react";
import {PrivatePlan} from "./private-plan.jsx";
import {downloadHistory} from "./comparisons.js";
import {rolloutStatus} from "./continuity.js";
import {components, criteria, modes, outcomes, recordKey, records, renewal} from "./rollout-review.js";

function label(row) {
  return [row["Site alias"],row.Host || "Unknown host",row.backend,row.Topology,
    row.mode,row.Release,row.date,row.Reviewer].join(" · ");
}
function result(item) {
  return item ? [item.state,item.reference].filter(Boolean).join(" · ") : "Missing";
}
function Evidence({row, board}) {
  const status = rolloutStatus(board,row);
  const waiting = criteria.filter(([title]) => row.results?.[title].state !== "Observed");
  const missing = components.filter(k => !row.versions?.[k]);
  return <details>
    <summary>{label(row)} · {status}</summary>
    <p>Paused pending independent review by {row.Reviewer}. {waiting.length} checks need evidence.
      {missing.length > 0 && " Missing versions for " + missing.join(", ")}
      {!row.Host && " Legacy note without a host. Historical use only."}</p>
    <p>{components.map(k => k + " " + (row.versions?.[k] || "unknown")).join(" · ")}</p>
    <ul>{criteria.map(([title,owner,behavior]) =>
      <li key={title}>{title} · {result(row.results?.[title])} · {owner} to verify {behavior}</li>)}</ul>
  </details>;
}

export function RolloutReview() {
  const [board,setBoard] = useState([]);
  const latest = React.useRef([]);
  const [from,selectFrom] = useState(0), [to,selectTo] = useState(1);
  const [message,tell] = useState("");
  function merge(value) {
    const rows = records(value);
    const merged = new Map(latest.current.map(r => [recordKey(r),r]));
    for (const row of rows) merged.set(recordKey(row),row);
    if (merged.size > 200) throw Error();
    latest.current = [...merged.values()];
    setBoard(latest.current);
    tell("Loaded private notes for review only. Identical rows appear once.");
    return "Prior candidates loaded for review only.";
  }
  async function load(file) {
    try {
      if (!file || file.size > 2000000) throw Error();
      merge(JSON.parse(await file.text()));
    } catch { tell("Cannot merge these notes. Check dates, complete records and the 200 record limit."); }
  }
  function append(event) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const read = k => {
      const value = fields.get(k);
      return typeof value === "string" ? value.trim() : "";
    };
    const row = Object.fromEntries(["Site alias","Host","Release","Topology","Reviewer","date","mode","backend"]
      .map(k => [k,read(k)]));
    const versions = Object.fromEntries(components.map(k => [k,read(k)]));
    const results = Object.fromEntries(criteria.map(([k]) =>
      [k,{state:read(k),reference:read(k+" reference")}]));
    try {
      merge([{...row,versions,results}]);
      event.currentTarget.reset();
    } catch { tell("Check the record limit, required aliases, date and evidence reference for every observed result."); }
  }
  const picker = (title,index,select) => <label>{title}
    <select value={index} onChange={e => select(Number(e.target.value))}>
      {board.map((row,i) => <option value={i} key={i}>{i+1} · {label(row)}</option>)}
    </select>
  </label>;
  return <details>
    <summary>Site rollout record · DIR and ZFS</summary>
    <p><a href="/#upgrade" target="_blank" rel="noreferrer">Open staged upgrade review on management</a></p>
    <p>Keep DIR paused for #948 and ZFS for #892. Only #53 decides deployment. Use private aliases and short evidence references. Record each host and mode separately. Include configuration changes in component version tags. Leave unknown versions blank.</p>
    <form onSubmit={append}>
      {["Site alias","Host","Release","Topology","Reviewer"].map(k =>
        <label key={k}>{k}<input name={k} required maxLength={60}/></label>)}
      <label>Backend <select name="backend"><option>DIR</option><option>ZFS</option></select></label>
      <label>Mode <select name="mode">{modes.map(m => <option key={m}>{m}</option>)}</select></label>
      <label>Evidence date <input type="date" required name="date"/></label>
      <fieldset><legend>Component versions</legend>{components.map(k =>
        <label key={k}>{k}<input name={k} maxLength={60}/></label>)}</fieldset>
      {criteria.map(([k,owner,behavior]) => <fieldset key={k}>
        <legend>{k} · {owner}</legend><p>{behavior}</p>
        <label>Outcome for {k}<select name={k}>{outcomes.map(o => <option key={o}>{o}</option>)}</select></label>
        <label>{k} evidence reference <input name={k+" reference"} maxLength={60}/></label>
      </fieldset>)}
      <button className="quiet">Add historical record</button>
    </form>
    <PrivatePlan kind="rollout" selection={board} onResume={merge}/>
    <label>Merge private rollout notes <input type="file" accept=".json" onChange={e => load(e.target.files[0])}/></label>
    <button className="quiet" disabled={!board.length} onClick={() => downloadHistory("rollout-review.json",board)}>Export private rollout notes</button>
    <p role="status">{message}</p>
    {board.map((row,i) => <Evidence row={row} board={board} key={i}/>)}
    {board.length > 1 && <>
      <h3>Compare evidence for an upgrade</h3>
      {picker("Original record",from,selectFrom)}{picker("Proposed record",to,selectTo)}
      {from === to ? <p>Choose two distinct records.</p> :
        <div className="table-wrap"><table>
          <thead><tr><th>Scope and component dependencies</th><th>Original</th><th>Proposed</th><th>Next review</th></tr></thead>
          <tbody>{renewal(board[from],board[to]).map(r => <tr key={r.title}>
            <th scope="row">{r.title}<small>{r.behavior}</small><small>{r.dependencies.join(", ")}</small></th>
            <td>{result(r.prior)}</td><td>{result(r.next)}</td>
            <td>{r.owner}<ul>{r.findings.map(f => <li key={f}>{f}</li>)}</ul></td>
          </tr>)}</tbody>
        </table></div>}
    </>}
  </details>;
}

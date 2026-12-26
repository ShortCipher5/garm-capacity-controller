import React, {useState} from "react";
import {siteLoss} from "./site-loss.js";

export function SiteLoss(){
  const [inputs,set]=useState({visibility:10,review:20,retire:30,end:40,south:2,extra:"build"});
  const base=siteLoss({...inputs,extra:""}), proposed=siteLoss(inputs);
  const update=(key,value)=>set(old=>({...old,[key]:value}));
  return <details>
    <summary>Rehearse a site outage · synthetic only</summary>
    <p>North has three interchangeable slots after reserves. Two original charges survive loss of contact.
      South stays healthy. Jobs stay queued throughout this eligibility study. Each is evaluated independently.
      Shared slots cannot serve every eligible job at once. No work moves.</p>
    <p>A1 build at minute 0 and A2 package at minute 4 require North. A2 needs two slots.
      B1 lint at minute 0 allows either site. C1 publish at minute 2 requires South. Other jobs need one slot.</p>
    {Object.entries({visibility:"Visibility restored",review:"Ownership and inventory verified",
      retire:"N2 retirement proven",end:"End of study",south:"Free South slots"}).map(([k,label]) =>
      <label key={k}>{label}{k==="south"?"":" (minute)"}
        <input type="number" min={1} max={k==="south"?3:1440} value={inputs[k]}
          onChange={e=>update(k,Number(e.target.value))}/></label>)}
    <label>Hypothetical additional approved South route
      <select value={inputs.extra} onChange={e=>update("extra",e.target.value)}>
        <option value="">None</option><option value="build">A1 build</option><option value="package">A2 package</option>
      </select>
    </label>
    {!proposed ? <p role="alert">Enter increasing whole minutes from 1 to 1440 and one to three South slots.</p> :
      <>
        <p>Minutes with no eligible job for the repository count once per interval.
          Stranded job-minutes count every waiting job separately. Each cell shows original → proposed.</p>
        <div className="table-wrap"><table><thead><tr><th>Repository</th><th>No eligible capacity (min)</th><th>Stranded job-minutes</th></tr></thead>
          <tbody>{base.totals.map((r,i)=><tr key={r.repo}><th scope="row">{r.repo}</th>
            <td>{r.withoutAny} → {proposed.totals[i].withoutAny}</td><td>{r.jobMinutes} → {proposed.totals[i].jobMinutes}</td></tr>)}</tbody>
        </table></div>
        <div className="table-wrap"><table><thead><tr><th>Minutes and evidence</th><th>North</th><th>Original routes</th><th>Proposed routes</th></tr></thead>
          <tbody>{base.rows.map((r,i)=><tr key={r.at}>
            <th scope="row">{r.at}–{r.until}<small>{r.note}</small></th>
            <td>{r.verified?"Service estimated":r.visible?"Visible only":"Unavailable"}<small>{r.retained} retained · {r.free.North} free</small></td>
            {[r,proposed.rows[i]].map((row,index)=><td key={index}>{row.eligibility.map(j=>
              <div key={j.job}>{j.job} · {j.available.join(" or ")||"Stranded"}</div>)}</td>)}
          </tr>)}</tbody>
        </table></div>
        <p>Estimate only. Each original stays with its original site. Visibility, a late observation or elapsed time cannot retire a charge. A real route requires separate authorization.</p>
      </>}
  </details>;
}

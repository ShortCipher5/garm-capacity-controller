import React,{useState} from "react";
import {quotaComparison} from "./service-replay.js";

function result(x){
  return x.met+" of "+x.demand+" met · "+x.unserved+" waiting · longest "+(x.longest??"unknown")+" min · "+x.borrowed+" borrowed";
}

export function QuotaComparison(){
  const [scope,setScope]=useState("busy");
  return <details>
    <summary>Offline quota comparison · synthetic fixture v1</summary>
    <p>These invented workloads use three identical slots. The busy team owns one and the quiet team owns two. Each keeps one protected. The proposal allows one loan per ten minutes when the quiet team has no waiting jobs. The simulation supplies exact retirement receipts. No settings are changed.</p>
    <label>Synthetic reader
      <select value={scope} onChange={event=>setScope(event.target.value)}>
        <option value="busy">Busy team</option>
        <option value="quiet">Quiet team</option>
      </select>
    </label>
    <table><caption>Same arrivals over 60 simulated minutes</caption>
      <thead><tr>{["Class and maximum","Fixed quota","Borrowing proposal","Change in jobs meeting target"].map(k=><th key={k} scope="col">{k}</th>)}</tr></thead>
      <tbody>{quotaComparison(scope).map(r=><tr key={r.tier}>
        <th scope="row">{r.tier} · {r.fixed.maximum} min</th>
        <td>{result(r.fixed)}</td><td>{result(r.proposal)}</td><td>{r.change}</td>
      </tr>)}</tbody>
    </table>
    <p>Illustrative service outcomes only. Real placement depends on eligibility, verified retirement and writer admission.</p>
  </details>;
}

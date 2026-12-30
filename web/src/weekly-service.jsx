import React from "react";

const describe=c=>c?"P95 "+c.P95+" s, maximum "+c.Maximum+" s (revision "+c.Revision+")":"unknown";

export function WeeklyService({review:w}){
  if(!w)return null;
  return <section aria-label="Weekly service review">
    <h3>Weekly service review</h3>
    <p>Maximum wait attainment uses the first target observed while queued. A later class receives no credit. Assignment uses the first observed start. Closing class uses the last assessment in the week.</p>
    <table>
      <caption>Coverage and outstanding exceptions for this scope</caption>
      <thead><tr><th scope="col">Measured</th><th scope="col">Count</th></tr></thead>
      <tbody>
        <tr><th scope="row">Met original maximum</th><td>{w.Covered?w.Met+" of "+w.Covered:"unknown"}</td></tr>
        <tr><th scope="row">Original target and exact wait known</th><td>{w.Covered} of {w.Observed}</td></tr>
        <tr><th scope="row">Original breaches</th><td>{w.Covered-w.Met}</td></tr>
        <tr><th scope="row">Incomplete timing or target</th><td>{w.Observed-w.Covered}</td></tr>
        <tr><th scope="row">Changed objective at close</th><td>{w.Reclassified}</td></tr>
        <tr><th scope="row">Closing objective unavailable</th><td>{w.UnknownClose}</td></tr>
      </tbody>
    </table>
    <div role="region" tabIndex={0} aria-label="Authorized source rows" style={{overflowX:"auto"}}>
    <table>
      <caption>Authorized source rows · {w.Rows?.length||0} of {w.Observed} completed jobs</caption>
      <thead><tr>{["Workflow / job","Wait","Queue","Assignment","Last assessment","Original","If reclassified"].map(name=><th key={name} scope="col">{name}</th>)}</tr></thead>
      <tbody>{w.Rows?.map((r,i)=><tr key={i}>
        <th scope="row">{r.Workflow||"unknown"} / {r.Job||"unknown"}</th>
        <td>{r.Wait<0?"unknown":r.Wait+" s"}</td>
        <td>{describe(r.Queued)}</td><td>{describe(r.Assigned)}</td>
        <td>{describe(r.Closing)} {r.LastSeen}</td>
        <td>{r.Outcome}</td><td>{r.Retrospective}</td>
      </tr>)}</tbody>
    </table>
    </div>
  </section>;
}

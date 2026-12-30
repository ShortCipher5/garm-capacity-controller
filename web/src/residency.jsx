import React from "react";

const minutes=ms=>(ms/60000).toLocaleString(undefined,{maximumFractionDigits:3});

export function Residency({report}){
  if(report.ResidencyUnavailable)return <p role="status">Admission ownership or borrowing history unavailable.</p>;
  if(!report.Residency?.length)return null;
  const rows=report.Residency;
  const sum=field=>rows.reduce((n,row)=>n+row[field],0);
  return <section aria-label="Charged minutes">
    <h2>Charged minutes by original owner</h2>
    <p>Visible total {minutes(sum("Total"))} minutes = {minutes(sum("Owned"))} owned + {minutes(sum("Borrowed"))} shared reserve + {minutes(sum("Unattributed"))} unattributed.</p>
    <p>Protected use is part of owned time. Unknown protection means the historical floor could not be established. Intervals are split into seven-day periods from the start of the billing month. Loans stay charged until retirement.</p>
    <div role="region" tabIndex={0} aria-label="Charged minute history" style={{overflowX:"auto"}}>
    <table><caption>Slot minutes within the visible scope, rounded after aggregation</caption>
    <thead><tr>{["Period start","Original repository","Owned","Protected","Protection unknown","Borrowed","Unattributed","Total"].map(k=><th key={k} scope="col">{k}</th>)}</tr></thead>
    <tbody>{rows.map(x=><tr key={x.Repository+x.From}>
      <th scope="row">{x.From}</th><td>{x.Repository||"unattributed"}</td>
      {["Owned","Protected","ProtectionUnknown","Borrowed","Unattributed","Total"].map(k=><td key={k}>{minutes(x[k])}</td>)}
    </tr>)}</tbody></table>
    </div>
  </section>;
}

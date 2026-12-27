import React,{useState} from "react";
import {investment,matched} from "./investment-study.js";

const dollars=n=>n==null?"Unknown":"USD "+(n/100).toFixed(2);
export function InvestmentStudy(){
  const [form,set]=useState({delay:"120",monthly:"240",extra:"120",budget:"400",target:"300",
    approved:false,coverage:false,resilient:true});
  const [open,toggle]=useState(false);
  const change=(k,v)=>set(old=>({...old,[k]:v}));
  const study=React.useMemo(()=>open && form.delay && form.target && investment({...form,
    delay:+form.delay,target:+form.target}),[open,form]);
  return <details onToggle={e=>toggle(e.currentTarget.open)}>
    <summary>Compare a self-hosted purchase with tuning · synthetic week</summary>
    <p>Seven daily peaks, 91 arrivals. North H0 has 4 cores, 8 GiB RAM, 16 GiB disk and 3 slots.
      South H1 has 2 cores, 4 GiB RAM, 8 GiB disk and 2 slots. Shared ceiling 5.
      C needs all of H0 and only has that original route. A and B may use either host.
      H2 would add 6 cores, 12 GiB RAM, 24 GiB disk and 4 slots elsewhere after commissioning.
      It contributes zero current capacity. Costs are monthly assumptions. All waits are seconds.</p>
    <p>Current weights A/B/C are 2/1/1. Equal uses 1/1/1. Prefer B uses 1/2/1.
      Resize A alone from 2 cores, 4 GiB RAM and 8 GiB disk to half that size, holding execution time fixed.
      Three synthetic matched samples (before → after seconds, peak mCPU / RAM MiB / disk MiB)</p>
    <ul>{matched.map((m,i)=><li key={i}>{m.before} → {m.after} · {m.peak.join(" / ")}</li>)}</ul>
    {Object.entries({delay:"Commissioning delay in seconds",target:"Maximum wait per repository",
      monthly:"Monthly fleet cost in USD",extra:"Added monthly cost in USD",budget:"Monthly budget in USD"}).map(([k,v])=>
      <label key={k}>{v}<input type="number" min="0" value={form[k]} onChange={e=>change(k,e.target.value)}/></label>)}
    {Object.entries({approved:"Assume all H0 routes independently approved on H2 after commissioning",
      resilient:"Require the same target during loss of the busiest host",
      coverage:"Assume sustained demand and representative size evidence for this fictional comparison"}).map(([k,v])=>
      <label key={k}><input type="checkbox" checked={form[k]} onChange={e=>change(k,e.target.checked)}/>{v}</label>)}
    {open && (!study?<p role="alert">Enter a whole delay up to one year and a whole wait target up to one day.</p>:<>
      <p role="status">{study.recommendation}. {study.lowest && "Lowest modeled cost meeting selected waits and budget · "+
        study.lowest.name+" · "+dollars(study.lowest.cost)+". "} Recheck removal of the added route and delayed commissioning before any G11 decision.</p>
      <p>Reference execution seconds H0 / H1 · {study.usage.join(" / ")}. Repeat the identical arrival history with H{study.busiest} out.
        The minimum spare slot count is a ceiling on possible maintenance reserve. A free slot may lack the required resources or route.</p>
      {[study.ordinary,study.outage].map((plans,i)=><section key={i}>
        <h4>{i?"Busiest host unavailable":"Both original sites available"}</h4>
        <div className="table-wrap"><table>
          <thead><tr>{["Plan","Monthly cost","Min spare slots","Unserved heavy","Repository",
            "Completed / unmet","Useful s","Median / P95 / worst s"].map(h=><th key={h} scope="col">{h}</th>)}</tr></thead>
          <tbody>{plans.map(plan=><React.Fragment key={plan.name}>
            {plan.repositories.map((r,j)=><tr key={r.repo}>
              {j===0 && <><th rowSpan={3} scope="rowgroup">{plan.name}</th><td rowSpan={3}>{dollars(plan.cost)}</td>
                <td rowSpan={3}>{plan.reserve}</td><td rowSpan={3}>{plan.heavy}</td></>}
              <td>{r.repo}</td><td>{r.served} / {r.unmet}</td><td>{r.useful}</td>
              <td>{[r.median,r.p95,r.worst].map(n=>n??"—").join(" / ")}</td>
            </tr>)}
          </React.Fragment>)}</tbody>
        </table></div>
      </section>)}
      <p>Unmet includes work unfinished by week end. Every modeled completion is useful by assumption.
        A missing route or price, weaker coverage, or slower resized jobs can reverse a finding.
        Compare real evidence under Replay recorded routes. No purchase or configuration action is available.</p>
    </>)}
  </details>;
}

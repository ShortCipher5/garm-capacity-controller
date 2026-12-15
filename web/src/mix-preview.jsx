import React from "react";

// Called only with validateMix output. Desired totals are a target, so do
// not add them to charges that may already include some of those runners.
export function MixPreview({entries, server}) {
  const dimensions = [["runners","Slots"],["cpu_millis","CPU (mCPU)"],["ram_mib","RAM (MiB)"],["disk_mib","Disk (MiB)"]];
  return <section aria-label="Mixed runner budget preview">
    <h4>Desired mix against declared server budget</h4>
    <div className="table-wrap"><table><thead><tr>
      {["Resource","Desired total","Budget","Reserved now","Unreserved","Target vs budget"].map(t=><th key={t}>{t}</th>)}
    </tr></thead><tbody>{dimensions.map(([key,label])=>{
      const total = entries.reduce((n,e)=>n+e.count*(e[key] ?? 1),0);
      const limit = server?.budget?.[key], used = server?.allocated?.[key];
      const capped = Number.isSafeInteger(limit) && (key!=="disk_mib" || limit>0);
      return <tr key={key}><th scope="row">{label}</th><td>{total}</td>
        <td>{capped ? limit : limit===0 ? "Uncapped" : "Unknown"}</td>
        <td>{used ?? "Unknown"}</td><td>{capped && Number.isSafeInteger(used) ? Math.max(0,limit-used) : "Unknown"}</td>
        <td>{!capped ? "Unverified" : total>limit ? <strong className="drain-warning">{total-limit} over</strong> : (limit-total)+" remaining"}</td></tr>;
    })}</tbody></table></div>
    <p>Targets may overlap existing reservations. Check server reserves, placement eligibility, group and pool limits before activation. Only the writer can establish usable capacity at admission.</p>
  </section>;
}

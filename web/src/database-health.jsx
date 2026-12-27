import React from "react";
import {useFreshReport} from "./fresh-report.jsx";

const reasons={
 disk:"Disk reserve low. Review storage growth and request space before maintenance.",
 readers:"Continuous reader activity. Review long reports and stagger authorized exports.",
 checkpoint:"Growing backlog with no copy progress. Check reader overlap and disk reserve with the storage owner.",
 backup:"Missing verified copy or recovery objective exceeded. Ask the custodian for a consistent recovery point.",
 growth:"Rapid file growth. Compare WAL progress with page use and archive retention.",
 busy:"Lock conflicts. Check concurrent maintenance and overlapping writers.",
 wait:"Slow writer acquisition. Check lock pressure and queued writes.",
 duration:"Slow transaction. Review storage latency and recent batch sizes.",
 unavailable:"Missing storage or SQLite sample. Review the sampler and storage access."
};
const keys="database_bytes wal_bytes shm_bytes footprint_bytes available_bytes growth_bytes_per_second pages free_pages wal_mode wal_frames copied_frames readers continuous_read_seconds busy_events attempts_total writes_total busy_total wait_us_total duration_us_total mean_wait_us mean_duration_us backup_age_seconds backup_exposure_seconds loss_goal_seconds retention_days max_events removed_total".split(" ");
function Stats({values}){
 return <dl>{keys.map(k=><React.Fragment key={k}><dt>{k.replaceAll("_"," ")}</dt><dd>{values[k]?.toLocaleString()??"Unavailable"}</dd></React.Fragment>)}</dl>;
}
function Service({name,rows}){
 const p=rows[0],age=Date.now()-Date.parse(p.at),stale=age<0||age>75000;
 return <article>
  <h3>{name==="ledger"?"Ledger · admission and audit":"Archive · recorded observations"}</h3>
  <p>{stale?"Stale · pressure unknown":p.alerts.length?"Sustained pressure":"No sustained warnings"} · {p.at}</p>
  {!stale&&Object.entries(p.pressure).map(([key,count])=><p key={key}><strong>{p.alerts.includes(key)?"Warning":"Watch"} · {count} samples</strong> {reasons[key]}</p>)}
  <details id={"db-"+name}><summary>Last sample · readers, files and timing</summary><Stats values={p.values}/></details>
  <details><summary>Sample history · {rows.length}</summary>{rows.map((r,i)=><details key={i}><summary>{r.at} · {r.alerts.join(", ")||"No sustained warnings"}</summary><Stats values={r.values}/></details>)}</details>
 </article>;
}
export function DatabaseHealth({read,scope}){
 const [v,error,refresh]=useFreshReport(read,"database-health",scope),h=v?.history;
 return <section className="card" id="database-health">
  <h2>Database health</h2>
  <p>Writer process only. Reader activity can span overlapping reads. Times in microseconds exclude work before transaction acquisition except for the wait metric. Unavailable includes idle intervals and unsupported metrics.</p>
  <p><a href="#backups">Verified backups</a> · <a href="#workers">Sampler</a> · <a href="#db-ledger">Ledger readers</a> {h?.databases.archive&&<> · <a href="#db-archive">Archive readers and retention</a> · <a href="#observation-review">Observation evidence</a></>}</p>
  <button onClick={refresh}>Refresh cached evidence</button>
  {error?<p>Evidence unavailable</p>:!h?<p>Awaiting sample</p>:<>
   <details><summary>Warning thresholds</summary>{Object.entries(h.limits).map(([k,n])=><p key={k}>{k.replaceAll("_"," ")} · {n.toLocaleString()}</p>)}</details>
   {Object.entries(h.databases).map(([k,rows])=><Service key={k} name={k} rows={rows}/>)}
   {!h.databases.archive&&<p>Observation archive unavailable</p>}
  </>}
 </section>;
}

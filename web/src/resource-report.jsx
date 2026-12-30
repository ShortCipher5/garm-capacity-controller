import {Replay} from "./history-replay.jsx";
import {JobHistory} from "./job-history.jsx";
import {Evidence} from "./evidence.jsx";
import {calendar} from "./evidence.js";
import {downloadHistory} from "./comparisons.js";
import React,{useState} from "react";
import {overheadCosts,recurring,arrivalTrace,simulate,cpuTime,diskPeak,costReport,timeBuckets} from "./resource-report.js";
import {assignmentStats} from "./ci-health-assignment-trends.js";

const mib=n=>n===undefined?"—":(Number(n)/1048576).toFixed(1);
const money=cents=>(Number(cents)/100).toFixed(2);

export function ResourceReport({jobs,observed,duration,allowed}){
  const [server,setServer]=useState("");
  const [amount,setAmount]=useState("");
  const [currency,setCurrency]=useState("USD");
  const [basis,setBasis]=useState("slots");
  const [capacity,setCapacity]=useState("");
  const [overhead,split]=useState({})
  const servers=[...new Set(jobs.map(j=>j.server).filter(Boolean))];
  const cost=servers.includes(server)?costReport(jobs,server,amount,Number(capacity),basis,Date.parse(observed)):null;
  const breakdown=basis==="slots"?overheadCosts(cost,+capacity,overhead):null
  const time=n=>n===undefined?"—":duration(n);
  return <>
    <JobHistory jobs={jobs} duration={duration}/>
    <details><summary>Attempt timeline and measured resources</summary>
      <p>Individual job observations. Queue and execution can overlap other jobs. Provisioning here ends at start authorization. Registration observations do not measure runner readiness. Workflow revision and matrix leg require separate evidence. Use verified sizing cohorts for recommendations.</p>
      <div className="table-wrap"><table><thead><tr>{["Source / repo / workflow / run / attempt / job","Host and profile revision","Wait","Create to start authorization","Execution","CPU time / assigned vCPU time","RAM mean / peak / assigned MiB","Disk peak / assigned MiB","Outcome"].map(t=><th key={t}>{t}</th>)}</tr></thead>
        <tbody>{jobs.map((j,i)=><tr key={i}><td>{[j.source,j.repository_id,j.workflow_id,j.run_id,j.attempt,j.job_id].join(" / ")}</td>
          <td>{j.server||"—"} · {j.profile||"—"} {j.revision}</td><td>{j.queue?.basis==="observed_endpoints"?time(j.queue.nanoseconds):"—"}</td>
          <td>{time(j.create_to_start_claim_ns)}</td><td>{time(j.execution_ns)}<small> {j.started_at} {j.completed_at}</small></td>
          <td>{time(cpuTime(j))} / {time(j.allocated_millicpu&&j.execution_ns?BigInt(j.allocated_millicpu)*BigInt(j.execution_ns)/1000n:undefined)}</td>
          <td>{mib(j.measured?.ram?.mean_bytes)} / {mib(j.measured?.ram?.sample_peak_bytes)} / {j.allocated_ram_mib??"—"}</td>
          <td>{mib(diskPeak(j))} / {j.allocated_disk_mib??"—"}</td><td>{j.conclusion||j.status}{j.assignment_conflict&&" · assignment conflict"}</td></tr>)}</tbody>
      </table></div>
      <p>Measured CPU uses covered intervals. Assigned resources cover execution only. A peak is one sampled maximum. Missing measurements remain unknown.</p>
    </details>
    <Evidence rows={jobs} duration={duration}/>
    <details><summary>Hourly demand and maintenance review</summary>
      <p>Grouped by completion or last observation. Each row includes only observed work. Missing hours have unknown demand. Compare like weekdays before selecting a window. No maintenance is scheduled.</p>
      <div className="table-wrap"><table><thead><tr><th>UTC</th><th>Local start</th><th>Profiles</th><th>Samples / jobs</th><th>Wait P50 / P95</th></tr></thead>
        <tbody>{timeBuckets(jobs).map(row=>{
          const stats=assignmentStats(row.waits);
          return <tr key={row.hour}><td>{row.hour}:00</td><td>{new Date(row.hour.replace(" ","T")+":00Z").toLocaleString(undefined,{weekday:"short",hour:"numeric",timeZoneName:"short"})}</td>
            <td>{[...row.profiles].join(", ")}</td><td>{stats.count} / {row.jobs}</td><td>{time(stats.p50)} / {time(stats.p95)}</td></tr>;
        })}</tbody></table></div>
    </details>
    <Replay jobs={jobs}/>
    <WindowReview jobs={jobs} observed={observed} allowed={allowed}/>
    <Standby jobs={jobs}/>
    <details id="expenses"><summary>Estimate monthly host cost</summary>
      <p>Illustrative 30 days ending {observed}. Costs use the selected host’s full continuous supply. Only filtered completed assignments entirely within the window contribute. Missing assignments stay in the remainder.</p>
      <label>Cost host <select value={servers.includes(server)?server:""} onChange={e=>{setServer(e.target.value);split({});setCapacity("");setAmount("");}}><option value="">Select recorded host</option>{servers.map(s=><option key={s}>{s}</option>)}</select></label>
      <label> Currency <input maxLength={3} value={currency} onChange={e=>setCurrency(e.target.value.toUpperCase().replace(/[^A-Z]/g,""))}/></label>
      <label> Monthly amount <input type="number" min="0" step=".01" value={amount} onChange={e=>setAmount(e.target.value)}/></label>
      <label> Allocation basis <select value={basis} onChange={e=>{setBasis(e.target.value);split({});setCapacity("");}}>
        <option value="slots">Execution slot time</option><option value="cpu">Covered CPU time</option><option value="reserved">Assigned vCPU time</option></select></label>
      <label> Continuous {basis==="slots"?"slots":"vCPUs"} <input type="number" min="1" value={capacity} onChange={e=>setCapacity(e.target.value)}/></label>
      {!servers.length?<p>No verified assignment hosts in this selection. {currency.length===3&&amount!==""&&+amount>=0?currency+" "+amount+" unallocated. Cost per successful job unavailable.":""}</p>:!cost||currency.length!==3?<p>Choose a host and enter a monthly cost, currency and whole supply.</p>:
        cost.exceeded?<p>Observed usage exceeds entered supply. Review capacity and intervals.</p>:<>
          {basis==="slots"&&<Investment key={server} jobs={jobs} server={server} capacity={capacity} amount={amount} currency={currency}/>}
          <h4>Attributed by repository</h4>
          {cost.repositories.map(([repo,value])=><p key={repo}>{repo} · {currency} {money(value)}</p>)}
          <details><summary>Workflow and outcome breakdown</summary>{cost.rows.map(row=><p key={row.key}>{row.key} · {currency} {money(row.cents)}</p>)}</details>
          {basis!=="slots"&&<p>Same vCPU supply, other basis · {(()=>{const other=costReport(jobs,server,amount,Number(capacity),basis==="cpu"?"reserved":"cpu",Date.parse(observed));return !other||other.exceeded?"Cannot allocate":(basis==="cpu"?"Assigned":"Measured")+" "+currency+" "+money(other.cents-other.residual)+" attributed, "+other.unknown+" excluded"})()}</p>}
          {basis==="slots"&&<details><summary>Review non-execution occupancy</summary>
            <p>Optional operator assumptions for this host and period, in slot hours. Exclude execution and overlapping time. Blank categories stay unknown. Do not extrapolate from current runner counts.</p>
            {["Prepared","Held","Registered idle","Provisioning and retirement","Failed creation","Verified unused"].map(k=><label key={k}>{k}<input type="number" min="0" step=".001" value={overhead[k]??""} onChange={e=>split({...overhead,[k]:e.target.value})}/></label>)}
            {breakdown?<>{breakdown.rows.map(r=><p key={r.name}>{r.name} · {currency} {money(r.cents)}</p>)}<p>Still unattributed after assumptions · {currency} {money(breakdown.remaining)}</p></>:<p role="alert">Check precision and overlap. Non-execution time must fit the remaining slot hours.</p>}
          </details>}
          {allowed&&<button disabled={basis==="slots"&&!breakdown} type="button" onClick={()=>allowed()&&downloadHistory("host-cost.json",{server,amount,currency,basis,capacity,observed,operatorBreakdown:breakdown,excluded:cost.unknown,residualCents:String(cost.residual),rows:cost.rows.map(r=>({...r,cents:String(r.cents)}))})}>Export private cost allocation</button>}
          <p>Unallocated or unobserved {currency} {money(cost.residual)} of {money(cost.cents)}. {cost.unknown} excluded assignments. Full host spend per observed successful job {cost.successful?currency+" "+money(cost.cents/BigInt(cost.successful)):"unavailable"}.</p>
        </>}
      <p>Time outside the sample cannot be classified from job evidence alone. Change the basis to compare assumptions. No billing or purchase action.</p>
    </details>
  </>;
}

function Investment({jobs,server,capacity,amount,currency}){
  const [profile,setProfile]=useState("");
  const [compatible,setCompatible]=useState(false);
  const [repo,setRepo]=useState("");
  const [workflow,setWorkflow]=useState("");
  const profiles=new Set(jobs.filter(j=>j.server===server&&j.profile).map(j=>j.profile));
  const trace=arrivalTrace(jobs,server,profile);
  const slots=Number(capacity);
  const baseline=simulate(trace,slots);
  const [adjusted,resize]=useState("")
  const variants={"Current slots":baseline,...(adjusted&&baseline.length&&simulate(trace,+adjusted).length?{"Resized profile":simulate(trace,+adjusted)}:{}),"Second host":simulate(trace,slots*(compatible?2:1)),
    "Prefer repository":simulate(trace,slots,repo),"20% faster workflow":simulate(trace,slots,"",workflow),
    "Free one idle slot":simulate(trace,slots+1),
    ...(slots>1&&baseline.length?{"Reserve one spare":simulate(trace,slots-1)}:{})};
  return <details><summary>Compare capacity investments</summary>
    <p>Choose one interchangeable profile on this host. Enter slots available for jobs after reserves above. Replay uses exact arrivals from finished assignments only, oldest first with a 30-minute aging boundary. No setup latency, other loads, routing changes or eligibility checks are modeled.</p>
    <label>Replay profile <select value={profile} onChange={e=>{setProfile(e.target.value);setCompatible(false);setRepo("");setWorkflow("");}}>
      <option value="">Choose profile</option>{[...profiles].map(p=><option key={p}>{p}</option>)}</select></label>
    <label><input type="checkbox" checked={compatible} onChange={e=>setCompatible(e.target.checked)}/> Assume an identical second host with eligible routes and sufficient shared limits for every selected job</label>
    <label>Preferred repository <select value={repo} onChange={e=>setRepo(e.target.value)}><option value="">None</option>{[...new Set(trace.map(j=>j.repo))].map(k=><option key={k}>{k}</option>)}</select></label>
    <label>Slots after resizing <input min="1" max="10000" type="number" value={adjusted} onChange={e=>resize(e.target.value)}/></label>
    <p>Use the same host and a reviewed size mix. Runtime is held fixed. Reserving a spare removes one slot throughout this trace. Compare each repository’s worst wait before assuming a benefit.</p>
    <label>Optimized workflow <select value={workflow} onChange={e=>setWorkflow(e.target.value)}><option value="">None</option>{[...new Set(trace.map(j=>j.repo+"/"+j.workflow))].map(k=><option key={k}>{k}</option>)}</select></label>
    <p>{trace.length} included of {jobs.length} filtered jobs. The second host costs another {currency} {amount} monthly even if ineligible. Other scenarios assume unchanged spend. Freeing one slot requires an existing eligible idle reservation. No recommendation without current route and load evidence.</p>
    {!baseline.length?<p>Choose 1–500 comparable jobs with exact queue and execution observations.</p>:<div className="table-wrap"><table>
      <thead><tr><th>Scenario</th><th>Repository</th><th>Jobs</th><th>Modeled wait in seconds · median / P95 / worst</th></tr></thead>
      <tbody>{Object.entries(variants).map(([title,rows])=>rows.map((r,i)=><tr key={title+r.repo}><td>{title}</td><td>{r.repo}</td><td>{r.count}</td>
        <td>{[r.median,r.tail,r.max].map(v=>v.toFixed(1)).join(" / ")} {baseline[i]&&r.max>baseline[i].max&&" · longer worst wait"}</td></tr>))}</tbody>
    </table></div>}
  </details>;
}

function Standby({jobs}){
  const [mode,setMode]=useState("unregistered preparation");
  const [cold,setCold]=useState("");
  const [ready,setReady]=useState("");
  const [window,setWindow]=useState("");
  const [hits,setHits]=useState("");
  const [sample,setSample]=useState("");
  const sizes=[...new Set(jobs.filter(j=>!j.assignment_conflict&&j.allocated_millicpu&&j.allocated_ram_mib&&j.allocated_disk_mib)
    .map(j=>[j.server,j.profile,j.revision,j.allocated_millicpu,j.allocated_ram_mib,j.allocated_disk_mib].join(" / ")))];
  const valid=sizes.includes(sample)&&[cold,ready,window,hits].every(v=>v!==""&&Number.isFinite(+v)&&+v>=0&&+v<=86400)&&+window>0&&Number.isInteger(+hits);
  const hours=+window/3600;
  const [cpu,ram,disk]=sample.split(" / ").slice(-3).map(Number);
  const saved=+cold-+ready;
  return <details><summary>Cold start and standby sensitivity</summary>
    <p>Compare one spare against zero in a chosen hour. Enter independent timings and eligible hits for this mode. The history feed cannot tell which requests could use a spare.</p>
    <label>Spare type <select value={mode} onChange={e=>{setMode(e.target.value);setReady("");setHits("");}}>
      <option>unregistered preparation</option><option>eligible registered stock idle</option></select></label>
    <p>{mode.startsWith("eligible")?"Only for separately eligible stock pools. Guarded minimum idle stays zero. A registered runner may accept a job while creates are paused.":"Full reservation before registration. Requires commissioned preparation support."}</p>
    <label>Host / profile / revision / mCPU / RAM and disk MiB <select value={sample} onChange={e=>{setSample(e.target.value);setHits("");}}>
      <option value="">Select assigned size</option>{sizes.map(s=><option key={s}>{s}</option>)}</select></label>
    {sample&&calendar(jobs.filter(j=>[j.server,j.profile,j.revision,j.allocated_millicpu,j.allocated_ram_mib,j.allocated_disk_mib].join(" / ")===sample),false).map(w=><p key={w.key}>{w.key} UTC · {w.count} starts · queue P95 {w.wait.count?Number(w.wait.p95)/1e9+" s":"—"} · create to start authorization P95 {w.create.count?Number(w.create.p95)/1e9+" s":"—"}. Cold versus prepared unknown.</p>)}
    <label>Cold seconds <input type="number" min="0" value={cold} onChange={e=>setCold(e.target.value)}/></label>
    <label>Ready seconds <input type="number" min="0" value={ready} onChange={e=>setReady(e.target.value)}/></label>
    <label>Reserved spare seconds <input type="number" min="1" max="3600" value={window} onChange={e=>setWindow(e.target.value)}/></label>
    <label>Eligible hits <input type="number" min="0" value={hits} onChange={e=>setHits(e.target.value)}/></label>
    {valid&&+window<=3600?<p>{(hours*cpu/1000).toFixed(2)} vCPU hours · {(hours*ram).toFixed(1)} MiB hours RAM · {(hours*disk).toFixed(1)} MiB hours disk. Modeled queue seconds saved {(+hits*saved).toFixed(1)}. {saved>0?"Matching the spare time requires "+Math.ceil(+window/saved)+" hits.":"No time benefit."} This compares time only. A sibling needing the last slot would wait. Review competing demand before changing capacity.</p>:<p>No estimate until the inputs are complete. Zero spares remains an option.</p>}
  </details>;
}

function WindowReview({jobs,observed,allowed}){
  const profiles=[...new Set(jobs.map(j=>j.profile).filter(Boolean))].sort();
  const [pick,choose]=useState("");
  const heavyProfile=profiles.includes(pick)?pick:"";
  const [date,setDate]=useState("");
  const [hour,setHour]=useState("0");
  const [slots,setSlots]=useState("");
  const [extra,overlap]=useState(""),[offset,atHour]=useState("0"),[length,hours]=useState("1")
  const start=Date.parse(date+"T00:00:00Z")+Number(hour)*3600000;
  const windows=date&&slots!==""&&hour!==""&&Number.isInteger(+hour)&&+hour>=0&&+hour<=23?recurring(jobs,start,+slots,Date.parse(observed),heavyProfile):[];
  const reduced=extra!==""&&Number.isSafeInteger(+extra)&&+extra>=0&&+extra<=+slots?recurring(jobs,start,+slots-+extra,Date.parse(observed),heavyProfile):[];
  const local=t=>({time:new Date(t).toString(),utcOffsetMinutes:-new Date(t).getTimezoneOffset()});
  const combined=windows.map((w,i)=>({...w,local:local(w.utc),history:w.history.map(h=>({...h,local:local(h.at)})),
    clockChange:w.history.some(h=>local(h.at).utcOffsetMinutes!==local(w.utc).utcOffsetMinutes),overlap:reduced[i]&&i>=+offset&&i<+offset+(+length)?reduced[i].history.map(h=>h.overSeconds):null}))
  return <details><summary>Compare recurring maintenance windows</summary>
    <p>Enter the first UTC hour of three candidates within seven days of the observation. Enter remaining interchangeable slots after the first withdrawal. Filter the job history to comparable work. Local offsets can change between weeks.</p>
    <label>UTC date <input type="date" value={date} onChange={e=>setDate(e.target.value)}/></label>
    <label>UTC hour <input type="number" min="0" max="23" value={hour} onChange={e=>setHour(e.target.value)}/></label>
    <label>Remaining eligible slots <input type="number" min="0" value={slots} onChange={e=>setSlots(e.target.value)}/></label>
    <label>Heavy profile for this comparison<select value={heavyProfile} onChange={e=>choose(e.target.value)}>
      <option value="">Unclassified</option>
      {profiles.map(p=><option key={p} value={p}>{p}</option>)}
    </select></label>
    <label>Additional slots withdrawn <input type="number" value={extra} min="0" max={slots} onChange={e=>overlap(e.target.value)}/></label>
    <label>Overlap starts <select value={offset} onChange={e=>atHour(e.target.value)}>{[0,1,2].map(i=><option key={i} value={i}>Hour {i+1}</option>)}</select></label>
    <label>Overlap hours <select value={length} onChange={e=>hours(e.target.value)}>{[1,2,3].map(i=><option key={i}>{i}</option>)}</select></label>
    {extra!==""&&!reduced.length&&<p>Check additional slots against remaining capacity.</p>}
    {combined.map(w=><details key={w.utc}><summary>{w.utc} · {new Date(w.utc).toString()}</summary>
      <p>Observed overlap in {w.coveredWeeks} of 4 weeks. This does not establish complete coverage.</p>
      {heavyProfile&&<p>{heavyProfile} exposure by week · {w.history.map(h=>h.heavyJobs===null?"unknown":h.heavyJobs+" jobs, "+h.heavySlotSeconds+" slot seconds").join(" / ")}</p>}
      {w.clockChange&&<p>Local offset changed across comparable weeks. Review UTC and local arrivals separately.</p>}
      {w.overlap&&<p>{+slots-+extra} slots after both withdrawals · weekly seconds above that ceiling {w.overlap.map(n=>n??"unknown").join(" / ")}</p>}
      {w.history.map(h=><p key={h.at}>{h.at} · {new Date(h.at).toLocaleString()} · {h.peak===null?"No coverage":
        h.peak+" observed peak · "+h.overSeconds+" seconds over · "+h.repositories.join(", ")+" · "+h.profiles.join(", ")+" · longest wait (s) "+(h.worstWait??"unknown")+" from "+h.waitSamples+" starts"}</p>)}
      <p>{w.estimate===null?"Collect four comparable weeks before estimating demand.":"Median peak of first three weeks "+w.estimate+" · fourth week actual minus estimate "+w.error+" slots."}</p>
    </details>)}
    <p>Observed overlap of finished jobs is a lower bound. Excludes unresolved jobs and unknown assignments. Missing intervals, incidents, route changes or incompatible sizes can invalidate this comparison. No maintenance is scheduled.</p>
    <button type="button" disabled={!windows.length||!allowed||(extra!==""&&!reduced.length)} onClick={()=>{if(allowed())downloadHistory("windows.json",{observed,heavyProfile,slots,extra,offset,length,windows:combined,stop:"Cancel for stale evidence, uncertain originals or changed eligibility. Check overlapping withdrawals again."});}}>Export window review</button>
  </details>;
}

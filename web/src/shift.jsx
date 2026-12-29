import {useWorkflowReview} from "./workflow-review.jsx";
import React, { useState, useRef } from "react";
import {
  incidentKey, jobKey, monitorCurrent, fresh,
  checks,
  snapshot,
  difference,
  upgrade,
  digestGroups,
} from "./shift.js";
import { downloadHistory } from "./comparisons.js";
import { routes, matchWait, elapsed } from "./operations.js";
import { describeWait } from "./operator-overview.jsx";
export function Shift({ data, summary, activity, interrupted }) {
  const [alias, name] = useState(""),
    [tasks, mark] = useState([]),
    [report, show] = useState(null),
    [issue, note] = useState(""),
    [change, select] = useState([]),
    [busy, setBusy] = useState(false);
  const [minutes, group] = useState(15),
    [quiet, silence] = useState(false);
  const [selected, pick] = useState(null);
  const candidates = [
    ...(data.incidents?.rows||[]).filter(r=>!r.recovered).map(r=>[JSON.stringify(incidentKey(r)), "#"+r.id+" · "+r.scope+" · "+r.rule]),
    ...(activity?.rows||[]).filter(j=>j.state==="queued").map(j=>[JSON.stringify(jobKey(j)), "Job "+j.job+" · attempt "+j.attempt])
  ];
  const latest = useRef(null);
  latest.current = {data,summary,activity,interrupted};
  async function handle(file) {
    setBusy(true);
    note("");
    show(null);
    try {
      if (interrupted) throw Error();
      const current = await snapshot(data, summary, activity, alias, tasks, file?null:selected);
      if (latest.current.interrupted || latest.current.data!==data || latest.current.activity!==activity || latest.current.summary!==summary) throw Error();
      if (!file) {
        downloadHistory("private-shift.json", current);
        return;
      }
      if (file.size > 1500000) throw Error();
      const old = JSON.parse(await file.text()),
        rows = difference(old, current);
      if (latest.current.interrupted || latest.current.data!==data || latest.current.activity!==activity || latest.current.summary!==summary) throw Error();
      show({ old, current, rows, data, summary, activity });
    } catch {
      note(
        "Cannot compare. Check the site alias, file format, observation order and duplicate identities. Refresh and retry.",
      );
    } finally {
      setBusy(false);
    }
  }
  const jobs = !interrupted && fresh(activity?.observed_at) && fresh(data.observed_at) ? activity.rows : [];
  const groups = !interrupted && fresh(summary?.observed_at) && summary.policy_revision===data.policy_revision ? summary.groups||[] : [];
  const digest = digestGroups((data.incidents?.rows || []).map(r=>{
    const ids=groups.filter(g=>g.hosts?.includes(r.scope)).map(g=>g.id).sort();
    return {...r,group_id:r.group_id ?? (ids.length===1?ids[0]:null)};
  }), minutes);
  return (
    <details id="shift-report">
      <summary>Shift handoff and recovery changes</summary>
      <p>
        Private report for an independently authenticated reviewer. Keep the
        copy disabled. This unsigned comparison neither verifies database
        consistency nor transfers writer authority. Confirm the site separately.
        Unknown originals stay charged.
      </p>
      <details>
        <summary>Incident digest · local preview</summary>
        <label>
          Group related symptoms within{" "}
          <select value={minutes} onChange={(e) => group(+e.target.value)}>
            {[5, 15, 30, 60].map((n) => (
              <option key={n} value={n}>
                {n} minutes
              </option>
            ))}
          </select>
        </label>
        <label>
          <input
            type="checkbox"
            checked={quiet}
            onChange={(e) => silence(e.target.checked)}
          />{" "}
          Rehearse quiet hours
        </label>
        <p>
          {digest.length} groups ·{" "}
          {data.incidents?.rows?.filter((r) => !r.recovered).length ?? "unknown"}{" "}
          open.{" "}
          {interrupted || !monitorCurrent(data.incidents)
            ? "Monitor unavailable. "
            : ""}
          Links use current group membership and matching job decisions. Verify causality separately.
        </p>
        {digest.map((list) => {
          const first=list[0], g=groups.find(x=>x.id===first.group_id);
          const waiting=jobs.find(j=>{
            if (j.state!=="queued" || !g) return false;
            const decision=matchWait(j,data.fleet_summary?.recent_waits,jobs)[0];
            return decision?.host===first.scope && g.hosts?.includes(first.scope) && g.pools?.includes(decision.pool);
          });
          return <article key={first.id}>
            <strong>
              {list[0].scope} · {first.group_id || "Group unverified"} · {list.length} events
              {" · "}{waiting?"Oldest linked job "+waiting.job+" · "+elapsed(waiting.span):"No verified job link"}
            </strong>
            {list.map((r) => (
              <p key={r.id}>
                #{r.id} {r.severity} · {r.rule} ·{" "}
                {r.unknown || interrupted || !monitorCurrent(data.incidents)
                  ? "Evidence missing"
                  : r.ack
                    ? "Acknowledged"
                    : "Open"}{" "}
                ·{" "}
                {quiet && r.severity !== "critical"
                  ? "Quiet preview"
                  : "Review now"}{" "}
                · {r.operator || (r.scope==="Fleet"?"Fleet operator":"Host operator")} · {r.action || "Inspect original"}
                {r.prior ? " · reopened after #"+r.prior : ""}
              </p>
            ))}
          </article>
        })}
        {data.incidents && <a href="#incidents" onClick={()=>document.getElementById("incidents")?.setAttribute("open","")}>Inspect individual incidents</a>}
      </details>
      <label>
        Private site reference
        <input
          value={alias}
          maxLength={80}
          onChange={(e) => {
            name(e.target.value);
            show(null);
          }}
        />
      </label>
      <p>
        Use the same non-sensitive reference when reopening. Exports contain
        timestamps, scoped fingerprints, states and selected tasks. Treat them
        as private. Recent operations and observations are bounded.
      </p>
      <label><input type="checkbox" checked={!!selected} onChange={e=>pick(e.target.checked?[]:null)}/>
        Limit exported incidents and jobs to a selection. Other categories remain included.</label>
      {selected && <fieldset><legend>Unresolved items</legend>
        {candidates.map(([k,label])=><label key={k}><input type="checkbox" checked={selected.includes(k)}
          onChange={e=>pick(e.target.checked?[...selected,k]:selected.filter(x=>x!==k))}/>{label}</label>)}
        {selected.some(k=>!candidates.some(([id])=>id===k)) && <p role="alert">Selection changed. Clear and reselect before exporting.</p>}
      </fieldset>}
      {checks.map((k) => (
        <label key={k}>
          <input
            type="checkbox"
            checked={tasks.includes(k)}
            onChange={(e) =>
              mark(
                e.target.checked ? [...tasks, k] : tasks.filter((x) => x !== k),
              )
            }
          />
          {k}
        </label>
      ))}
      <div>
        <button
          className="quiet"
          disabled={interrupted || busy || !alias.trim()}
          onClick={() => handle(null)}
        >
          Export private shift report
        </button>
        <label>
          Compare shift or disabled snapshot
          <input
            type="file"
            disabled={interrupted || busy || !alias.trim()}
            accept=".json"
            onChange={(e) => {
              const f = e.target.files[0];
              e.target.value = "";
              if (f) handle(f);
            }}
          />
        </label>
      </div>
      {busy && <p role="status">Comparing evidence…</p>}
      {issue && <p role="alert">{issue}</p>}
      {report &&
        (interrupted || !fresh(data.observed_at) || report.data !== data ||
        report.activity !== activity ||
        report.summary !== summary ? (
          <p role="status">
            Observation changed. Reopen the earlier report to compare.
          </p>
        ) : (
          <>
            <p>
              Earlier {report.old.at} · current {report.current.at}. Earlier
              operator marked {report.old.tasks.join(", ") || "no tasks"}.
              Confirm these independently.
            </p>
            <p>
              Missing sources ·{" "}
              {[
                ...new Set([...report.old.missing, ...report.current.missing]),
              ].join(", ") || "none reported"}
              . No missing row proves cleanup.
            </p>
            <div className="table-wrap" role="region" aria-label="Shift comparison" tabIndex={0}>
              <table>
                <thead>
                  <tr>
                    <th>Scope</th>
                    <th>Reference</th>
                    <th>Finding</th>
                  </tr>
                </thead>
                <tbody>
                  {report.rows.map((r) => (
                    <tr key={r.id}>
                      <td>{r.category}</td>
                      <td>{r.label || "Reference"} · {r.id.slice(0, 14)}</td>
                      <td>{(r.category==="Incident"&&!monitorCurrent(data.incidents))||(r.category==="Workflow"&&!fresh(activity?.observed_at))?"Unverified · refresh feed":r.state}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        ))}
      <details>
        <summary>Upgrade impact by changed component</summary>
        {Object.entries(upgrade).map(([key, v]) => (
          <div key={key}>
            <label>
              <input
                type="checkbox"
                checked={change.includes(key)}
                onChange={(e) =>
                  select(
                    e.target.checked
                      ? [...change, key]
                      : change.filter((x) => x !== key),
                  )
                }
              />
              {key}
            </label>
            {change.includes(key) && <p>{v}</p>}
          </div>
        ))}
        <p>
          Preserve the earlier evidence with its original site and revision.
          Recovery reviewer verifies restore compatibility. Writer operator
          reconciles custody. Owner retains the release decision under #53.
        </p>
      </details>
    </details>
  );
}
export function Triage({ data, hosts, activity, summary, interrupted }) {
  const rows = activity?.rows || [],
    j = rows.find((r) => r.state === "queued");
  const review=useWorkflowReview();
  const {key,revision,origin}=review?.selected || {};
  const oldest=useRef(null);
  React.useLayoutEffect(()=>{
    if(review?.selected) {
      const panel=document.getElementById("workflow-review");
      if(!(panel instanceof HTMLDetailsElement))return;
      panel.open=true;
      panel.querySelector("summary").focus({preventScroll:true});
      panel.scrollIntoView({block:"start"});
    }
  },[review?.selected]);
  const options = routes(data, summary, hosts, Date.now());
  const id = (x) => JSON.stringify(jobKey(x));
  const chosen = key ? rows.find((x) => id(x) === key) : j;
  const w =
    chosen && matchWait(chosen, data.fleet_summary?.recent_waits, rows)[0];
  const active = [
    ...new Set(options.filter((r) => r.fit > 0).map((r) => r.p.size_profile+" on "+r.id+" × "+r.fit)),
  ];
  const next =
    !w ? ["Workflow operator", "Refresh job and decision evidence", "daily-jobs"]
    : w.reason === "lane_occupied"
      ? ["Writer operator", "Check original retirement", "lifecycle"]
      : w.reason === "host_eligibility"
        ? [
            "Repository operator",
            "Verify workflow and pool membership",
            "commissioning",
          ]
        : ["Capacity operator", "Review proposed limits", "broker-policy"];
  const [fallback,explain]=useState("");
  React.useEffect(()=>{
    let focused;
    function track(e) {
      focused=e.target.closest("#daily-jobs,#daily-servers,#incidents,#broker-policy,#triage,#commissioning,#lifecycle,#shift-report") ? e.target : null;
    }
    const observer=new MutationObserver(()=>{
      if(focused && !focused.isConnected && document.activeElement===document.body){
        focused=null;
        explain("The focused item left the latest view. Review the updated queue before continuing.");
        document.getElementById("triage")?.focus();
      }
    });
    document.addEventListener("focusin",track);
    observer.observe(document.body,{childList:true,subtree:true});
    return ()=>{document.removeEventListener("focusin",track);observer.disconnect();};
  },[]);
  function back(queue) {
    const target = queue && origin===oldest.current ? document.getElementById("daily-jobs") : origin;
    if (target?.isConnected) {
      target.focus({ preventScroll: true });
      target.scrollIntoView({ block: "center" });
    } else {
      explain("The original control is no longer available. Check the updated job list.");
      document.getElementById("daily-jobs")?.focus();
    }
  }
  return (
    <section className="triage" id="triage" tabIndex={-1}>
      {fallback && <span role="status">{fallback} <button onClick={()=>{document.getElementById("triage")?.focus();explain("");}}>Dismiss</button></span>}
      <strong>
        {!data.admission_ready || data.guarded_inventory_hold
          ? "Check writer readiness"
          : data.incidents?.rows?.some((r) => !r.recovered)
            ? "Review incidents"
            : interrupted || !monitorCurrent(data.incidents)
              ? "Monitoring unconfirmed"
              : "Check fleet observations"}
      </strong>
      <a href="#daily-routes">
        Budget fits ·{" "}
        {active.join(", ") ||
          (options.length ? "No confirmed fits" : "Read capacity")}{" "}
        · independent routes
      </a>
      {j && review && (
        <button ref={oldest} className="quiet" onClick={e=>review.investigate(j,e.currentTarget)}>
          Investigate oldest · #{j.job} · {elapsed(j.span)}
        </button>
      )}
      {key && (
        <details open id="workflow-review">
          <summary id="workflow-review-heading">Delayed workflow review</summary>
          {revision!==data.policy_revision && <p role="status">Writer revision changed. Recheck this job and its current route before editing.</p>}
          {chosen ? (
            <>
              <p>
                {chosen.source} · repository {chosen.repo} · workflow {chosen.workflow} · run {chosen.run} · job{" "}
                {chosen.job} · attempt {chosen.attempt} · {chosen.state} · read only
              </p>
              <a href={"/#workflow-detail?"+new URLSearchParams({source:chosen.source,repository:chosen.repo,workflow:chosen.workflow})} target="_blank" rel="noreferrer">Compare this workflow</a>
              <p>Workflow read {activity.observed_at || "unavailable"} · ledger read {data.observed_at || "unavailable"}.
                {(!fresh(activity.observed_at) || !fresh(data.observed_at)) && " Refresh stale or missing observations before acting."}</p>
              {chosen.state === "queued" ? (
                <>
                  <p>
                    {w
                      ? describeWait(w.reason) + " Observed " + w.observed_at + (Date.parse(w.observed_at)<=Date.now()?" · "+elapsed({nanoseconds:(Date.now()-Date.parse(w.observed_at))*1e6})+" ago":" · age unknown")
                      : "No exact decision. Refresh the workflow and capacity feeds."}
                  </p>
                  {options
                    .filter((r) => w && r.id === w.host && r.p.pool_id === w.pool && r.repo.repository_id===chosen.repo)
                    .map((r) => (
                      <p key={r.id}>
                        {r.id} · {r.p.size_profile} · {r.groups.map(g=>g.id).join(", ") || "No confirmed group"} ·{" "}
                        {r.fit > 0
                          ? r.fit + " budget fits"
                          : r.reasons.join(", ") || "At limit"}
                      </p>
                    ))}
                  <p>
                    {w && <>Recorded route {w.host} / {w.pool} · </>}
                    {next[0]} · <a href={"#" + next[2]}>{next[1]}</a>
                  </p>
                </>
              ) : (
                <p>Current job state changed. Recheck the original decision.</p>
              )}
            </>
          ) : (
            <p role="status">
              This job is outside the latest read. Its outcome remains
              unresolved.
            </p>
          )}
          <button type="button" className="quiet" onClick={()=>back(true)}>Return to filtered queue</button>{" "}
          <button type="button" className="quiet" onClick={()=>{
            review.clear();
            back(false);
          }}>Close review and return</button>
        </details>
      )}
    </section>
  );
}

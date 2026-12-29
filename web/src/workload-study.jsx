import React, { useState } from "react";
import {forecastReview,pressureStreams,exampleCycles,weekdayDemand} from "./seasonal-pressure.js";
import { grouped,percentile,time } from "./observation-review.js";
import {
  coverageReason,
  experiment,
  outcome,
  periods,
  storage,
  pressureRanking,
  phaseReview,
  explainPerformance,
  sizingReviews,
} from "./workload-study.js";
export function WorkloadStudy({
  jobs,
  events,
  job,
  asOf,
  partial,
  Grid,
  number,
  pick,
}) {
  const [example,simulate]=useState(false), [limit,adjust]=useState("90"), [retries,include]=useState(false);
  const [days, set] = useState("30"),
    [candidate, choose] = useState(""),
    [threshold, change] = useState("10");
  const [by, groupBy] = useState("repository"),
    [metric, sortBy] = useState("hours");
  const compare = periods(jobs, asOf, +days);
  const coverage = grouped(jobs, (j) => coverageReason(j, asOf));
  const id = (j) => JSON.stringify([j.profile, j.profile_revision]);
  const same = job
    ? jobs.filter((j) =>
        ["repository", "workflow", "logical_job", "matrix", "revision"].every(
          (k) => j[k] === job[k],
        ),
      )
    : [];
  const priorResult=j=>{
    const earlier=jobs.filter(x=>!x.conflicts.length && x.attempt===j.attempt-1 &&
      ["repository","workflow","revision","run_id","logical_job","matrix"].every(k=>j[k]&&j[k]===x[k]));
    return earlier.length===1?outcome(earlier[0]):"Unknown";
  };
  const trial =
    !partial && job &&
    candidate &&
    candidate !== id(job) &&
    threshold &&
    +threshold >= 0 &&
    Number.isFinite(+threshold)
      ? experiment(same, id(job), candidate, +threshold)
      : null;
  const inspect = (j) => (
    <button
      className="quiet"
      key={j.key}
      onClick={() => {
        pick(j.key);
        document.getElementById("selected-original")?.focus();
      }}
    >
      #{j.job}
    </button>
  );
  const streams=React.useMemo(()=>example?exampleCycles():pressureStreams(events),[events,example]);
  const pressure = storage(events, asOf);
  const facts=events.filter(e=>e.confidence!=="inferred" && e.request_id);
  const reservations=grouped(facts,e=>JSON.stringify([e.synthetic,e.request_id]));
  const phases=same.filter(j=>!j.conflicts.length && (retries||j.attempt===1) &&
    ["profile","profile_revision","server","group","revision","matrix","logical_job","workflow"].every(k=>j[k]&&j[k]===job[k]));
  const byPhase=grouped(phases.flatMap(j=>phaseReview(j)),row=>row[0]);
  const sizing = partial ? [] : sizingReviews(jobs, asOf);
  return (
    <>
      <details>
        <summary>Runner sizing opportunities ({sizing.length})</summary>
        <p>
          At least six independent, fully measured first successes within 30
          days on the same server, group, workflow revision, matrix leg and
          profile. The most recent job is held out. Each percentage compares the
          highest sampled peak with its recorded reservation.
        </p>
        {partial ? (
          <p>Load all pages to compare sizing.</p>
        ) : sizing.length ? (
          <Grid
            head={[
              "Workflow / leg",
              "Host / profile",
              "Runs",
              "Peak CPU / RAM / disk",
              "Next step",
              "Holdout",
            ]}
            rows={sizing
              .slice(0, 20)
              .map(({ latest: j, peaks, count, reason }) => [
                [
                  j.rows[0]?.synthetic ? "Synthetic" : null,
                  j.repository,
                  j.workflow,
                  j.logical_job,
                  j.matrix,
                ]
                  .filter(Boolean)
                  .join(" / "),
                [j.server, j.profile, j.profile_revision].join(" / "),
                count,
                peaks.map((p) => number(100 * p) + "%").join(" / "),
                reason,
                inspect(j),
              ])}
          />
        ) : (
          <p>
            No qualifying opportunities in this selection. Check coverage,
            headroom and comparable runs.
          </p>
        )}
        <p>
          Inspect the holdout and compare proposed limits against training peaks
          before reviewing <a href="#profiles">runner profiles</a>. Short bursts
          can be missed. Verify duration and failure rates with a matched trial
          before rollout. No policy is changed here.
        </p>
      </details>
      <details>
        <summary>Where time and memory go</summary>
        <label>
          Compare{" "}
          <select value={by} onChange={(e) => groupBy(e.target.value)}>
            <option value="repository">Repositories</option>
            <option value="workflow">Workflow revisions and jobs</option>
            <option value="server">Servers</option>
            <option value="group">Scaling groups</option>
          </select>
        </label>
        <label>
          Rank by{" "}
          <select value={metric} onChange={(e) => sortBy(e.target.value)}>
            <option value="hours">Execution hours</option>
            <option value="wait">P95 queue delay</option>
            <option value="peak">Peak sampled memory</option>
          </select>
        </label>
        <p>
          Top 20 in the filtered archive. Counts show coverage for each
          measurement. Conflicting jobs stay in the total only. Inspect the
          longest execution, P95 queue observation or largest memory sample for
          the selected ranking. {partial && "Partial history."}
        </p>
        <Grid
          head={[
            "Recorded identity",
            "Jobs",
            "Hours",
            "P95 wait (s)",
            "Peak MiB",
            "Inspect",
          ]}
          rows={pressureRanking(jobs, by, metric)
            .slice(0, 20)
            .map((r) => [
              r.name,
              r.count,
              ...[
                r.hours,
                r.wait,
                r.peak == null ? null : r.peak / 1048576,
              ].map((v, i) =>
                v == null ? "—" : number(v) + " (" + r.counts[i] + ")",
              ),
              r.original ? inspect(r.original) : "—",
            ])}
        />
      </details>
      <details>
        <summary>Observed demand and coverage</summary>
        <Grid head={["Repository / definition / leg / attempt / host / group / size", "Eligible", "Excluded", "Unknown", "Originals"]}
          rows={grouped(jobs,j=>JSON.stringify([j.repository,j.workflow,j.revision,j.logical_job,j.matrix,j.attempt,j.server,j.group,j.profile,j.profile_revision])).map(([k,list])=>{
            const reasons=list.map(j=>coverageReason(j,asOf));
            const eligible=reasons.filter(x=>x==="Comparable").length;
            const unknown=reasons.filter(x=>["Incomplete historical identity","Conflicting identity"].includes(x)).length;
            return [JSON.parse(k).map(x=>x||"?").join(" / "),eligible,list.length-eligible-unknown,unknown,list.map(inspect)];
          })}/>
        {job&&<>
          <h4>Selected leg and original size · stage durations</h4>
          <label><input type="checkbox" checked={retries} onChange={e=>include(e.target.checked)}/> Include reruns for timing only</label>
          <p>{phases.length} attempts · {new Set(phases.map(j=>j.run_id).filter(Boolean)).size} distinct runs · {phases.filter(j=>outcome(j)==="cancelled").length} cancelled.
          Same host and original group required. Endpoints overlap, so read the total separately.</p>
          <Grid head={["Stage","Known / attempts","Median s","P95 s"]} rows={byPhase.map(([k,list])=>{
            const values=list.filter(r=>Number.isFinite(r[1])&&!r[2].includes("standby")).map(r=>r[1]);
            return [k,values.length+" / "+list.length,number(percentile(values,.5)),number(percentile(values))];
          })}/>
        </>}
        <p>
          {jobs.length} distinct job IDs ·{" "}
          {
            jobs.filter((j) =>
              j.rows.some(
                (e) => e.kind === "queued" && e.confidence !== "inferred",
              ),
            ).length
          }{" "}
          exact arrivals ·{" "}
          {
            jobs.filter((j) =>
              j.rows.some(
                (e) =>
                  e.kind === "execution_started" && e.confidence !== "inferred",
              ),
            ).length
          }{" "}
          observed starts · {jobs.filter((j) => j.duration != null).length}{" "}
          paired executions · {jobs.filter((j) => j.attempt > 1).length}{" "}
          retries. Earlier queue sightings do not prove current demand.
        </p>
        <Grid
          head={[
            "Repository / outcome",
            "Jobs",
            "Missing arrival",
            "Originals",
          ]}
          rows={grouped(jobs, (j) => j.repository + " / " + outcome(j)).map(
            ([k, list]) => [
              k,
              list.length,
              list.filter(
                (j) =>
                  !j.rows.some(
                    (e) => e.kind === "queued" && e.confidence !== "inferred",
                  ),
              ).length,
              list.map(inspect),
            ],
          )}
        />
        <Grid
          head={["Sizing evidence", "Jobs", "Inspect attempts"]}
          rows={coverage.map(([k, list]) => [
            k,
            list.length,
            list.map(inspect),
          ])}
        />
        <p>
          {partial ? "Incomplete pages. " : ""}Unobserved arrivals are unknown.
          Cancelled jobs contribute only witnessed execution. Jobs with unknown
          outcomes cannot supply a full runtime.
        </p>
      </details>
      <details>
        <summary>Explain a change in runner hours</summary>
        <label>
          Days in each period
          <input
            type="number"
            min="1"
            max="365"
            value={days}
            onChange={(e) => set(e.target.value)}
          />
        </label>
        <p>
          Two adjacent windows ending at the archive read. Execution is split at
          the boundary. Volume uses the earlier mean first-attempt duration, or
          the new mean for new work. Failed time is a subset. Queue delay is
          outside runner hours. Empty windows have no observed work and may be
          incomplete.
        </p>
        <Grid
          head={[
            "Workflow cohort",
            "Earlier h",
            "Recent h",
            "Volume Δ s",
            "Duration Δ s",
            "Retry Δ s",
            "Unknown Δ s",
            "Failed s now",
            "Queue s now",
            "Change s",
          ]}
          rows={compare.map((x) => [
            x.label,
            number(x.before.total / 3600),
            number(x.after.total / 3600),
            number(x.volume),
            number(x.runtime),
            number(x.retry),
            number(x.unknown),
            number(x.after.failed),
            x.after.waits ? number(x.after.queue) : "—",
            number(x.change),
          ])}
        />
        <Grid head={["Rerun","Preceding leg outcome","Current outcome","Observed seconds"]}
          rows={jobs.filter(j=>j.attempt>1&&j.at<asOf&&j.at+(j.duration||0)*1000>asOf-Number(days)*2*86400000)
            .map(j=>[inspect(j),priorResult(j),outcome(j),number(j.duration)])}/>
        <p>Outcome before a retry is context only. The reason for retrying needs independent confirmation.</p>
        {compare.map((x) => (
          <p key={x.label}>
            {x.label} · {!x.before.ids.length?"New workload":!x.after.ids.length?"Absent in later window":"Both windows"} · jobs {[...new Set([...x.before.ids, ...x.after.ids])].map(id=>inspect(jobs.find(j=>j.key===id)))} ·
            profiles{" "}
            {[...new Set([...x.before.profiles, ...x.after.profiles])].join(
              ", ",
            ) || "unknown"}{" "}
            · policies{" "}
            {[...new Set([...x.before.policies, ...x.after.policies])].join(
              ", ",
            ) || "unknown"}
          </p>
        ))}
      </details>
      {job && (
        <details>
          <summary>Matched profile experiment</summary>
          <p>
            Same repository, workflow revision, run, logical job, matrix and
            physical host. Compare an original with a later attempt on a
            different allocation. Rerun selection may bias results. Only
            measured successful pairs contribute to runtime change.
          </p>
          <label>
            Alternative allocation
            <select value={candidate} onChange={(e) => choose(e.target.value)}>
              <option value="">Select profile revision</option>
              {[
                ...new Set(
                  same
                    .filter(
                      (j) =>
                        j.profile && j.profile_revision && id(j) !== id(job),
                    )
                    .map(id),
                ),
              ].map((k) => (
                <option key={k} value={k}>
                  {JSON.parse(k).join(" · ")}
                </option>
              ))}
            </select>
          </label>
          <label>
            Review rollback above runtime increase %
            <input
              type="number"
              min="0"
              value={threshold}
              onChange={(e) => change(e.target.value)}
            />
          </label>
          {trial && (
            <>
              <p>
                {trial.count} measured pairs · median change{" "}
                {number(trial.median)}% ·{" "}
                {trial.rollback
                  ? "Review rollback · failure or runtime threshold exceeded"
                  : "No automatic change. Verify coverage and workload equivalence."}
              </p>
              <Grid
                head={[
                  "Original",
                  "Alternative",
                  "Outcome", "Execution s · before / after", "Wait s · before / after",
                  "Runtime Δ %",
                  "Wait Δ s",
                  "RAM headroom bytes",
                ]}
                rows={trial.rows.map((r) => [
                  inspect(r.before),
                  inspect(r.after),
                  outcome(r.after), [r.before,r.after].map(j=>number(j.duration)).join(" / "), [r.before,r.after].map(j=>number(j.wait)).join(" / "),
                  number(r.change),
                  number(r.wait),
                  number(
                    r.after.resources?.memory_bytes -
                      r.after.stats.memory_bytes?.peak,
                  ),
                ])}
              />
            </>
          )}
        </details>
      )}
      <details>
        <summary>Seasonal demand and warning accuracy</summary>
        <Grid head={["UTC arrival day by group / profile","Exact waits","P95 s","Peak s"]} rows={weekdayDemand(jobs)}/>
        <label>Pressure threshold %<input type="number" min="1" max="100" value={limit} onChange={e=>adjust(e.target.value)}/></label>
        <label><input type="checkbox" checked={example} onChange={e=>simulate(e.target.checked)}/> Use nine synthetic weekly cycles for the forecast table</label>
        <p>One-minute retrospective comparison. The weekly estimate uses the median change in the same minute over the three preceding weeks. Recent uses the previous minute. Errors are percentage points. Measured time counts consecutive minute bins only. Decision slots are sampled at evaluations. Missing intervals, outages and capacity changes break coverage.</p>
        {!streams.length || (!example&&partial) ? <p>Load complete pages with four or more weeks of minute readings.</p> :
          +limit>=1 && +limit<=100 && streams.map(s=>{
            const r=forecastReview(s.points,+limit);
            return <section key={s.name}><h4>{s.name}</h4>
              <p>Peak {number(r.peak)}% · {r.minutes} min at or above threshold · {r.gaps} missing bins · {r.excluded} outage or invalid readings</p>
              {r.models[0].n<3?<p>Collect more consecutive same-weekday readings. No reliable estimate.</p>:
                <Grid head={["Method","Held out","Mean absolute error","P95 error","False alarms","Missed","Hits","Median lead s"]}
                  rows={r.models.map(m=>[m.name,m.n,number(m.mae),number(m.p95),m.alarms,m.misses,m.hits,number(m.lead)])}/>}
            </section>;
          })}
        <p>Keep the simpler method unless improvements recur across held-out periods. No automatic changes.</p>
      </details>
      <details>
        <summary>Host pressure and scratch growth</summary>
        <h4>Original charges in this UTC selection</h4>
        <p>Open originals remain charged. An incomplete interval has no final slot time. Reservations and measured bytes are separate. Job peaks occur at different times.</p>
        <Grid head={["Host / pool / profile","Original","Reserved disk bytes","Slot seconds","Residency evidence","Job / peak RAM / peak disk bytes"]}
        rows={reservations.map(([key,list])=>{
          const starts=list.filter(e=>e.kind==="reserved"), ends=list.filter(e=>e.kind==="released");
          const start=starts[0],e=start||list[0];
          const sameScope=["server","pool","repository"].every(k=>new Set(list.map(x=>x[k]).filter(Boolean)).size<=1);
          const elapsed=sameScope&&starts.length===1&&ends.length===1&&time(ends[0])>=time(start)?(time(ends[0])-time(start))/1000:null;
          const linked=jobs.filter(j=>j.request_id===e.request_id&&j.rows[0].synthetic===e.synthetic&&!j.conflicts.length);
          return [[e.server,e.pool,e.profile].map(x=>x||"?").join(" / "),e.request_id,number(start?.resources?.disk_bytes),elapsed==null?"Unresolved":number(elapsed*(start.resources?.runners??1)),
            [...new Set(list.filter(x=>["prepared","held","cleanup","released","idle"].includes(x.kind)).map(x=>x.kind))].join(", ")||"Unknown",
            linked.length?linked.map(j=><span key={j.key}>{inspect(j)} {number(j.stats.memory_bytes?.peak)} / {number(j.stats.disk_bytes?.peak)} </span>):"Unattributed"];
        })}/>
        <h4>Filesystem observations</h4>
        <p>
          Latest gauge and change over up to four readings. Each filesystem is
          shown separately. Never add paths together. Confirm original ownership
          and retention before reviewing cleanup. A host-only change cannot
          identify abandoned data. Allocation deltas use matching host, pool and timestamps.
          Physical block sharing, image layers and unmatched growth remain unexplained. No deletion is implied.
        </p>
        {pressure.length ? (
          <Grid
            head={[
              "Server / source / scope / original",
              "Gauge",
              "Samples",
              "Last",
              "Used change",
              "Time to full s", "Job volume change at matching endpoints",
            ]}
            rows={pressure.map((r) => [
              r.scope,
              r.field,
              r.count,
              number(r.last),
              number(r.growth),
              r.stale ? "Stale" : partial?"Partial":number(r.seconds), r.linked.join(", ")||"Unattributed",
            ])}
          />
        ) : (
          <p>No attributable samples. Verify the observer and storage scope.</p>
        )}
        <details>
          <summary>Weekly forecast backtest</summary>
          <p>
            Four matching UTC intervals, each with four consecutive samples. The
            earlier three rates train the median. Compare the most recent
            training rate against the median on the held-out fourth interval.
            Missing samples, changed totals, cleanup or reported outages
            suppress the comparison.
          </p>
          {pressure.filter((r) => r.backtest && !partial).length ? (
            <Grid
              head={[
                "Scope",
                "Gauge",
                "Prior range / s",
                "Recent error / s",
                "Median error / s",
                "Held-out rate / s",
              ]}
              rows={pressure
                .filter((r) => r.backtest)
                .map((r) => [
                  r.scope,
                  r.field,
                  number(r.backtest.low) + " – " + number(r.backtest.high),
                  number(r.backtest.recentError),
                  number(r.backtest.seasonalError),
                  number(r.backtest.observed),
                ])}
            />
          ) : (
            <p>Insufficient comparable intervals.</p>
          )}
        </details>
        <p>
          Estimate requires four fresh declining free readings with unchanged
          totals and no gap above three minutes. Irregular intervals use elapsed
          time. Cleanup or missing readings suppress the estimate.
        </p>
      </details>
    </>
  );
}
export function Phases({ job, Grid, number }) {
  return (
    <Grid
      head={["Phase", "Seconds", "Confidence"]}
      rows={phaseReview(job).map(([k, v, why]) => [k, number(v), why])}
    />
  );
}

export function PerformanceSummary({ job, scores }) {
  const reasons = explainPerformance(job, scores);
  return (
    <section aria-label="Review the performance change">
      {reasons.length > 0 && (
        <ul>
          {reasons.map((message) => (
            <li key={message}>{message}</li>
          ))}
        </ul>
      )}
      <p>
        These comparisons cannot establish a cause. Verify the original steps
        and runner history before changing capacity.
      </p>
    </section>
  );
}

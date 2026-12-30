import {Alternatives,PlacementShadows} from "./placement-shadows.jsx";
import {DecisionComparison} from "./decision-comparison.jsx";
import {DemandCoverage} from "./demand-coverage.jsx";
import { anomalyReview, median } from "./anomalies.js";
import { ResourceAccounting } from "./resource-accounting.jsx";
import { WorkloadStudy, Phases, PerformanceSummary } from "./workload-study.jsx";
import { coverageReason } from "./workload-study.js";
import { OccupancyReview } from "./occupancy.jsx";
import { RecordedReplay } from "./recorded-replay.jsx";
import React, { useEffect, useRef, useState } from "react";
import {
  workflowRoutes,
  fitReview,
  grouped,
  jobEvidence,
  percentile,
  residency,
  time,
} from "./observation-review.js";
import "./observation-review.css";

const number = (x) =>
  Number.isFinite(x) ? Number(x.toFixed(2)).toLocaleString() : "—";
const stamp = (t) => new Date(t).toISOString().replace("T", " ").slice(0, 19);
const size = (r) =>
  r
    ? [
        r.cpu_millis,
        r.memory_bytes == null ? null : r.memory_bytes / 1048576,
        r.disk_bytes == null ? null : r.disk_bytes / 1048576,
        r.runners,
      ]
        .map(number)
        .join(" / ")
    : "—";
function Grid({ head, rows }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {head.map((h) => (
              <th scope="col" key={h}>
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              {row.map((v, k) => (
                <td key={k} data-label={head[k]}>
                  {v ?? "—"}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
const money = (c) => (c / 100).toFixed(2);
function Occupancy({events,asOf,partial,coverage}) {
  const [currency,code]=useState("USD"), [host,pick]=useState(""), [amount,price]=useState(""),
    [days,period]=useState("30"), [slots,supply]=useState(""), [cpu,millis]=useState(""),
    [overhead,reserve]=useState("0"), [verified,confirm]=useState(false);
  const hosts=[...new Set(events.map(e=>e.server).filter(Boolean))];
  const incomplete=partial || coverage.filtered || coverage.removed>0 || !(coverage.retention>=+days) ||
    events.some(e=>e.kind==="outage" && (!e.server || e.server===host) &&
      (!e.until || Date.parse(e.until)>asOf-Number(days)*86400000));
  function change(fn,v){confirm(false);fn(v);}
  return <details>
    <summary>Residency and ownership cost</summary>
    <p>Estimate one self-hosted server at a time. Never combine currencies or add the two alternative allocations.
      Supply the full period cost and usable capacity after system reserve. Each witnessed interval consumes one slot
      unless specified. Missing CPU sizes stay unattributed. No billing or invoice.</p>
    <label>Cost server <select value={host} onChange={e=>{
      change(pick,e.target.value);price("");supply("");millis("");reserve("0");
    }}><option value="">Select server</option>{hosts.map(h=><option key={h}>{h}</option>)}</select></label>
    <label>Currency code <input maxLength={3} value={currency} onChange={e=>{
      change(code,e.target.value.toUpperCase().replace(/[^A-Z]/g,""));price("");
    }}/></label>
    {/** @type {[string, typeof price, string][]} */ ([[days,period,"Billing days"],[amount,price,"Ownership cost"],[slots,supply,"Supplied slots"],
      [cpu,millis,"Available mCPU"],[overhead,reserve,"System reserve (% of cost)"]]).map(([v,set,label])=>
      <label key={label}>{label}<input type="number" min="0" step={set===price?"0.01":"1"}
        value={v} onChange={e=>change(set,e.target.value)}/></label>)}
    {incomplete?<p>Partial history. Residual spend remains unexplained.</p>:
      <label><input type="checkbox" checked={verified} onChange={e=>confirm(e.target.checked)}/>
        I independently verified complete interval coverage for this host and period</label>}
    {["Slot time","Reserved CPU time"].map((basis,i)=>{
      const report=currency.length===3 && hosts.includes(host) && overhead!=="" &&
        residency(events,host,+days,Number(i?cpu:slots),amount,asOf,
          {cpu:!!i,overhead:Number(overhead),complete:verified&&!incomplete});
      return <section key={basis}>
        <h4>{basis}</h4>
        {!report?<p>Enter a price, currency, valid period, whole reserve percentage and capacity for this basis.</p>:
          report.conflict?<p role="alert">Conflicting receipts or capacity exceeded. Review originals before estimating.</p>:<>
            <p>{stamp(asOf-Number(days)*86400000)} to {stamp(asOf)} UTC · {currency} {money(report.price)} spent ·
              system reserve {money(report.system)} · unobserved {money(report.unobserved?report.residual:0)} ·
              unallocated {report.unobserved?"unknown":money(report.residual)} (residual includes rounding) ·
              {report.gaps} missing, conflicting or open records. Closed receipts only.</p>
            <Grid head={["Repository / workflow / state",i?"Reserved core hours":"Slot hours",currency]}
              rows={report.ledger.map(x=>[x.key,number(x.hours),money(x.cents)])}/>
            <p>Compare system reserve kept separate with reserve distributed in proportion to attributed spend.
              The last row includes anonymous charges, residual capacity and any undistributed reserve.</p>
            <Grid head={["Repository","Direct","Including shared reserve"]}
              rows={[...report.shared.map(x=>[x.repo,money(x.cents),money(x.loaded)]),
                ["Unassigned",money(report.unassigned),money(report.loadedResidual)],
                ["Total",money(report.price),money(report.price)]]}/>
            <p>Total spend per observed successful execution hour {report.useful?money(report.price/report.useful):"unavailable"} ·
              per observed success {report.successes?money(report.price/report.successes):"unavailable"}.
              Missing successful records may overstate rates.</p>
          </>}
      </section>;
    })}
  </details>;
}

function Decision({ event }) {
  const d = event.decision;
  return (
    <section>
      <h4>
        Policy {d.policy_revision} · {stamp(time(event))} UTC
      </h4>
      <Alternatives decision={d} Grid={Grid}/>
      <p>Requested labels · {Array.isArray(event.labels) && event.labels.join(", ") || "Unavailable"}</p>
      {d.refusal && (
        <p role="alert">
          {d.refusal}. Check pool eligibility and workflow approval.
        </p>
      )}
      {d.snapshot_at && (
        <p>
          Planning snapshot {stamp(d.snapshot_at)} UTC ·{" "}
          {number((time(event) - Date.parse(d.snapshot_at)) / 1000)} s old at
          evaluation
        </p>
      )}
      <p>
        {d.fairness} · weight {d.weight ?? "—"} · priority {d.priority ?? "—"} ·
        maximum {d.maximum_runners ?? "—"} · group ceiling{" "}
        {d.group_limit ?? "—"} · idle target {d.minimum_idle ?? "—"} · wait{" "}
        {number(d.wait_seconds)} s
      </p>
      <Grid
        head={[
          "Server / pool",
          "Profile",
          "Rank",
          "Placement",
          "Budget",
          "Reserved",
          "Registered idle / available / busy / creating / prepared",
          "Constraints",
        ]}
        rows={(d.candidates || []).map((c) => [
          c.server + " / " + c.pool,
          c.profile,
          c.rank,
          c.selected
            ? "Proposed"
            : c.eligible === false
              ? "Blocked"
              : c.eligible
                ? "Recorded eligible · verify freshness"
                : "Unknown",
          size(c.capacity),
          size(c.reserved),
          [c.registered_idle ?? "—", c.idle ?? "—", c.busy ?? "—", c.creating ?? "—", c.prepared ?? "—"].join(" / "),
          c.reasons?.join(" · ") || "—",
        ])}
      />
      <p>
        Budget and reservations use mCPU / RAM MiB / disk MiB / slots. Other
        proposals · {d.competitors?.join(", ") || "None reported"}. Check
        eligibility and existing charges before changing a limit. Pool rank can
        precede reassignment of a job. A proposal cannot confirm an assignment.
      </p>
      {d.candidates?.some((c) => c.assignments?.length) && (
        <details>
          <summary>Existing charges by server · bounded sample</summary>
          {d.candidates.map((c, i) => (
            <p key={i}>
              {c.server} · {c.assignments?.join(", ") || "—"}
            </p>
          ))}
        </details>
      )}
    </section>
  );
}
const metrics = {
  wait: "Queue seconds",
  duration: "Execution seconds",
  total: "Completion seconds",
  prepare: "Preparation seconds",
  startup: "Create to available seconds",
  cleanup: "Cleanup seconds",
  charged: "Reserved seconds",
  cpu_millis: "CPU mCPU",
  memory_bytes: "RAM bytes",
  disk_bytes: "Disk bytes",
  temp_bytes: "Temporary bytes",
  inodes: "Inodes",
  disk_read_bytes: "Disk read bytes",
  disk_write_bytes: "Disk written bytes",
  rx_bytes: "Received bytes",
  tx_bytes: "Sent bytes",
  memory_stall_bp: "Memory stall bp",
  io_stall_bp: "I/O stall bp",
  oom_kills: "OOM kills",
  throttled_nanos: "Throttling ns",
  cpu_seconds: "CPU seconds",
};
function Analysis({ events, asOf, partial, coverage, focusJob, changeScope, single }) {
  const jobs = React.useMemo(() => jobEvidence(events), [events]);
  const [sensitivity, setSensitivity] = useState("30");
  const review = React.useMemo(
    () =>
      partial ? new Map() : anomalyReview(jobs, asOf, Number(sensitivity)),
    [jobs, asOf, partial, sensitivity],
  );
  const highlights = (j) => (review.get(j) || []).filter((s) => s.flagged);
  const flagged = jobs.filter((j) => highlights(j).length);
  const [axis, setAxis] = useState("repository"),
    [metric, setMetric] = useState("wait"),
    [id, pick] = useState(focusJob),
    [limits, setLimits] = useState(["1000", "2048", "10240"]);
  const value = (j) =>
    j.stats[metric]?.peak ?? j.stats[metric]?.delta ?? j[metric];
  const groups = grouped(jobs, (j) =>
    axis === "UTC day" ? stamp(j.at).slice(0, 10) : (j[axis] ?? "Unknown"),
  );
  const job = id ? jobs.find((j) => j.key === id) : jobs[0];
  const max = Math.max(1, ...jobs.map((j) => value(j) || 0));
  const complete = jobs.filter((j) => j.result);
  const comparable = job
    ? jobs.filter((j) =>
        [
          "server",
          "group",
          "repository",
          "workflow",
          "revision",
          "logical_job",
          "matrix",
          "profile",
          "profile_revision",
        ].every((k) => j[k] === job[k]),
      )
    : [];
  const cohort = comparable.filter((j) =>
    j.rows.some((e) => !["decision", "queued"].includes(e.kind)),
  );
  const target = limits.map((v, i) => Number(v) * (i ? 1048576 : 1));
  const screen = (target) => {
    if(partial || !job?.server || !job?.group)return "Require complete history with host and group";
    const excluded = cohort.find(
      (j) => coverageReason(j, asOf) !== "Comparable",
    );
    if (excluded)
      return "Review #" + excluded.job + " · " + coverageReason(excluded, asOf);
    const servers = new Set(cohort.map((j) => j.server));
    return (
      fitReview(cohort, target) +
      (servers.size > 1 ? " · multiple physical hosts" : "")
    );
  };
  const routes = React.useMemo(() => workflowRoutes(events), [events]);
  const selected = job?.rows.filter((e) => e.decision).reverse() || [];
  const changed = jobs.filter(
    (j) =>
      j.repository === job?.repository &&
      j.workflow === job?.workflow &&
      j.revision &&
      j.revision !== job?.revision,
  );
  const distinct = new Set(cohort.map((j) => j.run_id).filter(Boolean));
  if (id && !job) return <p role="status">{partial?"Load older events to find the original job.":"The original job is outside the retained range. No substitute selected."}</p>;
  return (
    <>
      <PlacementShadows jobs={jobs} partial={partial} Grid={Grid}/>
      <details>
        <summary>Workflow labels and runner profile suggestions ({routes.length})</summary>
        <p>Latest observed planning decision per job in loaded pages. A past fit requires a current eligibility check. Review the workflow and pool before changing <a href="#broker-policy">scaling groups</a>.</p>
        {routes.length ? <Grid head={["Repository / workflow", "Revision", "Requested labels", "Jobs without verified fit", "Previously eligible routes", "Next step"]}
          rows={routes.map(r => [(r.synthetic ? "Synthetic · " : "") + r.repository + " / " + r.workflow, r.revision || "Unknown", r.labels.join(", ") || "Unknown",
            r.unrouted + " of " + r.jobs, r.routes.map(c => [c.server,c.pool,c.profile].filter(Boolean).join(" / ")).join(" · ") || "None observed",r.suggestion])} />
          : <p>No archived stock placement decisions in this selection. Verify observation capture and the workflow allowlist.</p>}
      </details>
      <p>
        {jobs.length} jobs in loaded pages ·{" "}
        {jobs.filter((j) => j.adequate).length} with sustained CPU, RAM and disk
        coverage · {complete.length} known results.{" "}
        {partial
          ? "Load older pages before interpreting incomplete intervals."
          : ""}
      </p>
      {!!jobs.length && (
        <>
          <h3>Workload anomalies</h3>
          <label>
            Minimum deviation in this review
            <select
              value={sensitivity}
              onChange={(e) => setSensitivity(e.target.value)}
            >
              {["10", "20", "30", "50", "100", "200"].map((v) => (
                <option key={v} value={v}>
                  {v}%
                </option>
              ))}
            </select>
          </label>
          {partial ? (
            <p>Comparisons withheld until all matching pages are loaded.</p>
          ) : (
            <>
              <p>
                {flagged.length} highlighted jobs among{" "}
                {jobs.filter((j) => review.get(j)?.length).length} scored in the
                filtered history. Select a job for its baseline. This preview
                leaves incident settings unchanged.
              </p>
              {!!flagged.length && (
                <Grid
                  head={["Repository / workflow", "Job", "Outlier reasons"]}
                  rows={flagged.slice(0, 20).map((j) => [
                    j.repository + " / " + j.workflow,
                    <button
                      className="quiet"
                      onClick={() => {
                        pick(j.key);
                        document.getElementById("selected-original")?.focus();
                      }}
                    >
                      #{j.job}
                    </button>,
                    highlights(j)
                      .map((s) => s.reason + " " + s.label)
                      .join(" · "),
                  ])}
                />
              )}
            </>
          )}
          <details>
            <summary>How comparisons work</summary>
            <p>
              The last 30 days of retained, filtered evidence supply 5–30
              earlier successful first attempts from distinct runs. Repository,
              workflow, revision, job, matrix, group, host and profile revision
              must match. After a host or profile change, execution can use a
              separate prior placement until five local runs are available.
              Resource peaks require ten distinct readings with gaps no longer
              than a tenth of execution.
            </p>
            <p>
              Failure and retry shares use five completed attempts against five
              earlier groups of five. Only successes and failures count. A flag
              requires a deviation above the selected percentage of the median,
              three scaled median absolute deviations and a floor of 5 seconds,
              100 mCPU, 64 MiB or 20 percentage points. Confidence reflects
              sample count, with moderate at ten and high at twenty. Placement
              changes always have limited confidence. Registration, cleanup and
              execution throttle comparisons require ordered evidence. A throttle
              delta alone cannot establish the cause of a slower execution.
            </p>
          </details>
          <label>
            Compare archived jobs by
            <select value={axis} onChange={(e) => setAxis(e.target.value)}>
              {[
                "repository",
                "workflow",
                "revision",
                "logical_job",
                "matrix",
                "run_id",
                "runner_id",
                "attempt",
                "profile",
                "profile_revision",
                "group",
                "server",
                "result",
                "strategy",
                "UTC day",
              ].map((k) => (
                <option value={k} key={k}>
                  {k.replaceAll("_", " ")}
                </option>
              ))}
            </select>
          </label>
          <label>
            Archive metric
            <select value={metric} onChange={(e) => setMetric(e.target.value)}>
              {Object.entries(metrics).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
          </label>
          <Grid
            head={[
              "Scope",
              "Observed / jobs",
              "Median",
              "P95",
              "Success / failed / cancelled",
              "Known outcomes",
            ]}
            rows={groups.map(([name, list]) => {
              const values = list.map(value).filter(Number.isFinite),
                known = list.filter((j) => j.result);
              return [
                name,
                values.length + " / " + list.length,
                number(median(values)),
                number(percentile(values)),
                ["success", "failure", "cancelled"]
                  .map((r) =>
                    known.length
                      ? number(
                          (100 * known.filter((j) => j.result === r).length) /
                            known.length,
                        ) + "%"
                      : "—",
                  )
                  .join(" / "),
                known.length,
              ];
            })}
          />
          <p>
            Individual observations, newest first · {metrics[metric]}. Gauges
            show sampled peaks and counters show covered deltas. Select a job
            for its original evidence.
          </p>
          <div className="history-bars">
            {jobs.map((j) => (
              <button
                key={j.key}
                type="button"
                className="quiet"
                aria-pressed={job.key === j.key}
                onClick={() => pick(j.key)}
              >
                <span>
                  {stamp(j.at)} · {j.repository} / {j.workflow} #{j.job}
                </span>
                {Number.isFinite(value(j)) ? (
                  <progress max={max} value={value(j)} />
                ) : (
                  <span />
                )}
                {number(value(j))} {highlights(j).length > 0 && "· Outlier"}
              </button>
            ))}
          </div>
          <h3 id="selected-original" tabIndex={-1}>
            {job.repository} / {job.workflow} · job {job.job}
          </h3>
          <p>
            Runner {job.runner_id ?? "Unknown"} · Run {job.run_id ?? "—"} · attempt {job.attempt ?? "—"} ·{" "}
            {job.revision ?? "Revision unknown"} ·{" "}
            {job.logical_job ?? "Job name unknown"} /{" "}
            {job.matrix ?? "Matrix unknown"} · {job.server ?? "Host unknown"} ·{" "}
            {job.group ?? "Group unknown"} · {job.profile ?? "Profile unknown"}{" "}
            {job.profile_revision}
          </p>
          <button type="button" className="quiet" onClick={()=>changeScope(job)}>
            {single?"Compare with 30 days of repository history":"Inspect only this job"}
          </button>
          <h4>Comparison with earlier jobs</h4>
          {review.get(job)?.length ? (
            <>
              <Grid
                head={[
                  "Metric",
                  "Observed",
                  "Median",
                  "P95",
                  "Deviation / limit",
                  "Result",
                  "Confidence",
                  "History",
                ]}
                rows={review.get(job).map((s) => [
                  s.label,
                  number(s.value),
                  number(s.center),
                  number(s.p95),
                  number(s.delta) + " / ±" + number(s.limit),
                  s.reason,
                  s.confidence + " · n=" + s.count,
                  <details>
                    <summary>Inspect jobs</summary>
                    {s.originals.map((r) => (
                      <button
                        className="quiet"
                        key={r.key}
                        onClick={() => pick(r.key)}
                      >
                        #{r.job}
                      </button>
                    ))}
                  </details>,
                ])}
              />
              <PerformanceSummary job={job} scores={review.get(job)} />
            </>
          ) : (
            <p>
              {partial
                ? "Incomplete pages."
                : "Insufficient comparable history or eligible measurements. Include earlier jobs from the repository."}
            </p>
          )}
          {job.conflicts.length > 0 && (
            <p role="alert">
              Conflicting {job.conflicts.join(", ")}. Check source identity.
              Timings withheld.
            </p>
          )}
          {selected.length > 0 && <>
            <DecisionComparison selected={selected} job={job} Grid={Grid}/>
            <div id="original-decision" tabIndex={-1}><Decision event={selected[0]} /></div>
          </>}
          <nav aria-label="Investigate this original">
            <a href="#daily-jobs">Return to queue</a> ·{" "}
            <a
              href="#route-model"
              onClick={() => {
                const x = document.getElementById("route-model");
                if (x instanceof HTMLDetailsElement) x.open = true;
              }}
            >
              Preview changes
            </a>{" "}
            · <a href="#broker-policy">Review policy</a>
          </nav>
          <details>
            <summary>Lifecycle timeline · {job.rows.length} events</summary>
            <Grid
              head={[
                "Stage",
                "Occurred UTC",
                "Observed UTC",
                "Source",
                "Evidence",
                "Event ID",
              ]}
              rows={job.rows.map((e) => [
                e.kind.replaceAll("_", " "),
                stamp(time(e)),
                stamp(e.observed_at),
                e.source,
                e.confidence,
                e.event_id,
              ])}
            />
            {selected.slice(1).map((e) => (
              <Decision event={e} key={e.sequence} />
            ))}
            <p>
              Endpoint differences in seconds. Intervals may overlap. Blank
              measurements have missing, repeated or reversed endpoints.
            </p>
            <Phases job={job} Grid={Grid} number={number} />
            <Grid
              head={Object.values(metrics).slice(0, 7)}
              rows={[
                Object.keys(metrics)
                  .slice(0, 7)
                  .map((k) => number(job[k])),
              ]}
            />
          </details>
          <details>
            <summary>Measured resources and profile review</summary>
            <p>
              Reservation {size(job.resources)} · mCPU / RAM MiB / disk MiB /
              slots. Means weight individual samples equally. Network and
              cumulative CPU counters use the difference between ordered
              samples. Resets and single samples have no delta.
            </p>
            <Grid
              head={[
                "Measurement",
                "Samples",
                "Mean",
                "P95",
                "Peak",
                "Counter delta",
                "Mean / reserved",
              ]}
              rows={Object.entries(job.stats).map(([k, s]) => [
                metrics[k],
                s.n,
                number(s.mean),
                number(s.p95),
                number(s.peak),
                number(s.delta),
                job.resources?.[k]
                  ? number((100 * s.mean) / job.resources[k]) + "%"
                  : "—",
              ])}
            />
            <p>
              {distinct.size} independent run IDs · {cohort.length} jobs on this
              revision, leg and profile · {comparable.length - cohort.length}{" "}
              queue-only jobs excluded · {changed.length} jobs on other
              revisions excluded.
            </p>
            {["Target mCPU", "Target RAM MiB", "Target disk MiB"].map(
              (k, i) => (
                <label key={k}>
                  {k}
                  <input
                    type="number"
                    min="1"
                    value={limits[i]}
                    onChange={(e) =>
                      setLimits(
                        limits.map((x, j) => (i === j ? e.target.value : x)),
                      )
                    }
                  />
                </label>
              ),
            )}
            <p>
              Current size · {job.profile ?? "Unknown"} {job.profile_revision} ·
              compare sampled peaks with illustrative sizes or enter a custom
              target. No eligibility or performance assumption.
            </p>
            <Grid
              head={[
                "Illustrative size",
                "mCPU / RAM MiB / disk MiB",
                "Evidence check",
              ]}
              rows={[
                ["Small", 1000, 2048, 10240],
                ["Medium", 2000, 4096, 20480],
                ["Heavy", 4000, 8192, 40960],
              ].map(([name, cpu, ram, disk]) => [
                name,
                [cpu, ram, disk].join(" / "),
                partial
                  ? "Incomplete pages"
                  : screen([+cpu, +ram * 1048576, +disk * 1048576]),
              ])}
            />
            <a href="#profiles">Review available runner profiles</a>
            <p role="status">
              {partial
                ? "Finish loading the selected history first"
                : screen(target)}
            </p>
            <p>
              Estimated reservation reduction at unchanged runtime ·{" "}
              {["cpu_millis", "memory_bytes", "disk_bytes"]
                .map((k, i) =>
                  job.resources?.[k] && target[i] > 0
                    ? number(100 * (1 - target[i] / job.resources[k])) + "%"
                    : "—",
                )
                .join(" / ")}{" "}
              CPU, RAM and disk. Smaller limits may increase duration or
              failures.
            </p>
            <p>
              Samples expire after 30 days for sizing. Latest run held out.
              Includes every peak plus 20% headroom. Requires consecutive sample
              gaps no longer than 10% of execution. A later peak above 1.5 times
              the earlier median signals drift. Short bursts and runtime effects
              on another size remain unknown.
            </p>
          </details>
        </>
      )}
      <DemandCoverage coverage={coverage} jobs={jobs} events={events} asOf={asOf} partial={partial} Grid={Grid}/>
      <WorkloadStudy
        jobs={jobs}
        events={events}
        job={job}
        Grid={Grid}
        number={number}
        pick={pick}
        partial={partial}
        asOf={asOf}
      />
      <OccupancyReview
        events={events}
        jobs={jobs}
        asOf={asOf}
        Grid={Grid}
        number={number}
        partial={partial}
      />
      <RecordedReplay jobs={jobs} Grid={Grid} partial={partial || coverage.filtered || coverage.removed>0} />
      <Occupancy events={events} asOf={asOf} coverage={coverage} partial={partial} />
      <details>
        <summary>
          All event details · including unassigned resources and withdrawals
        </summary>
        <p>
          Only an exact independent provider cleanup receipt can support
          withdrawal review. Check each retained original separately. These
          records cannot clear live charges.
        </p>
        {events.map((e) => (
          <details key={e.sequence}>
            <summary>
              {stamp(time(e))} · {e.repository} {e.server} · {e.kind} ·{" "}
              {e.confidence}
            </summary>
            <pre>{JSON.stringify(e, null, 2)}</pre>
          </details>
        ))}
      </details>
    </>
  );
}

export function ObservationReview({ read }) {
  const root = useRef(null),
    current = useRef(null);
  const [page, setPage] = useState(null),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(false);
  const [query, setQuery] = useState({ synthetic: "false" });
  const expectedJob=useRef(null);
  const [focusJob,setFocusJob]=useState("");
  function reset(next) {
    expectedJob.current=null;
    setFocusJob("");
    current.current?.abort();
    current.current = null;
    setBusy(false);
    setQuery(next);
    setPage(null);
    setError(false);
  }
  useEffect(() => {
    const route = (e) => {
      const {repository,job_id}=e.detail||{};
      if(!repository||!job_id)return;
      inspect({synthetic:"false",repository,job_id},e.detail);
      root.current.open = true;
      root.current.scrollIntoView();
    };
    window.addEventListener("review-observations", route);
    return () => {
      window.removeEventListener("review-observations", route);
      current.current?.abort();
    };
  }, []);
  function inspect(next,expected=null){
    reset(next);
    expectedJob.current=expected;
    load(false,next,expected);
  }
  async function load(older = false, filters=query,expected=null) {
    current.current?.abort();
    const op = new AbortController();
    current.current = op;
    setBusy(true);
    setError(false);
    if (!older) setPage(null);
    try {
      const archive = Object.fromEntries(
        Object.entries(filters).filter(([, v]) => v),
      );
      if (older) archive.before = String(page.next_before);
      else archive.coverage = "true";
      archive.limit = "256";
      const p = await read("", { archive, signal: op.signal });
      expected=expected||expectedJob.current;
      if (expected && p.events.some(e=>e.repository!==expected.repository || e.job_id!==expected.job_id ||
        (expected.workflow && e.workflow && e.workflow!==expected.workflow) || (expected.run_id && e.run_id && e.run_id!==expected.run_id) || (expected.attempt && e.attempt && String(e.attempt)!==String(expected.attempt)))) throw Error();
      if (!op.signal.aborted)
        setPage(
          older
            ? {
                ...page,
                events: [...page.events, ...p.events],
                next_before: p.next_before,
              }
            : p,
        );
    } catch {
      if (!op.signal.aborted) {
        setPage(null);
        setError(true);
      }
    } finally {
      if (!op.signal.aborted) setBusy(false);
    }
  }
  return (
    <details id="observation-review" className="card commissioning" ref={root}>
      <summary>Scheduling and lifecycle archive</summary>
      <p>
        Review retained events by exact ID. All times are UTC. Older pages can
        contain late reports. Historical records never change current
        placements.
      </p>
      <ResourceAccounting key={query.synthetic} read={read} synthetic={query.synthetic} Grid={Grid} inspect={inspect}/>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          load();
        }}
      >
        <label>
          Evidence source
          <select
            value={query.synthetic}
            onChange={(e) => reset({ synthetic: e.target.value })}
          >
            <option value="false">Operational</option>
            <option value="true">Synthetic fixture</option>
          </select>
        </label>
        {[
          "repository",
          "workflow",
          "job_id",
          "server",
          "profile",
          "group",
          "request_id",
          "from",
          "until",
        ].map((k) => (
          <label key={k}>
            <span>{k.replaceAll("_", " ").replace(" id", " ID")}</span>
            <input
              maxLength={256}
              aria-label={"Archive " + k}
              placeholder={["from", "until"].includes(k) ? "UTC timestamp" : ""}
              value={query[k] || ""}
              onChange={(e) => reset({ ...query, [k]: e.target.value })}
            />
          </label>
        ))}
        <label>Retained range<select aria-label="Retained range" value="" onChange={e=>{
          const end=Date.now(), days=Number(e.target.value);
          reset({...query,from:days?new Date(end-days*86400000).toISOString():"",until:days?new Date(end).toISOString():""});
        }}><option value="">Choose dates</option><option value="1">Last 24 hours</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option><option value="0">All retained</option></select></label>
        <button disabled={busy}>
          {busy ? "Reading history…" : "Read archive"}
        </button>
      </form>
      {error && (
        <p role="alert">
          Could not read this history. Check the time range, authorization and
          archive health, then retry.
        </p>
      )}
      {page && (
        <>
          <p>
            <strong>
              {query.synthetic === "true"
                ? "Synthetic demonstration"
                : "Operational history"}
            </strong>{" "}
            · {stamp(page.as_of)} UTC · {page.retention_days} days ·{" "}
            {page.removed} expired or evicted
          </p>
          {page.coverage?.map((c) => (
            <p key={String(c.synthetic)}>
              {c.sampled_jobs} of {c.jobs} retained jobs have samples ·{" "}
              {c.completed_jobs} completed. Coverage counts matching repository
              and job IDs, excluding inferred events. Missing reports cannot
              establish zero demand.
            </p>
          ))}
          {page.next_before &&
            (page.events.length < 2048 ? (
              <button disabled={busy} onClick={() => load(true)}>
                Load older events
              </button>
            ) : (
              <p>Display limit reached. Narrow the scope or date range.</p>
            ))}
          {!page.events.length ? (
            <p>
              No matching events. Check the selected source, filters and
              retention.
            </p>
          ) : (
            <Analysis
              events={page.events}
              coverage={{retention:page.retention_days,removed:page.removed,
                filtered:Object.entries(query).some(([k,v])=>v && !["synthetic","repository"].includes(k))}}
              focusJob={focusJob}
              single={Boolean(query["job_id"])}
              changeScope={job=>{
                const end=Date.now();
                const scope=query["job_id"]?{from:new Date(end-30*86400000).toISOString(),until:new Date(end).toISOString()}:{job_id:job.job};
                inspect({repository:job.repository,synthetic:query.synthetic,...scope});
                setFocusJob(job.key);
              }}
              partial={!!page.next_before}
              asOf={Date.parse(page.as_of)}
            />
          )}
        </>
      )}
    </details>
  );
}

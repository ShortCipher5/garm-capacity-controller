import React, { useState } from "react";
import { incidentGroups, rateTrend } from "./daily.js";

const at = (x) => (Date.parse(x) > 0 ? new Date(x).toLocaleString() : "Unknown");
export function JobEvidenceLink({row}){
  const job=row?.workload;
  if(!job?.repository||!job.job_id||job.synthetic!==false)return null;
  return <a href="#observation-review" onClick={()=>window.dispatchEvent(new CustomEvent("review-observations",{detail:job}))}>
    Inspect {job.repository} · job {job.job_id} · attempt {job.attempt}</a>;
}
function Response({ row, report, generation, refresh }) {
  const [message, set] = useState("");
  async function submit(e) {
    e.preventDefault();
    const form = e.currentTarget,
      values = new FormData(form);
    form.reset();
    set("Saving…");
    try {
      const r = await fetch("/admin/api/v1/incident-action", {
        method: "POST",
        mode: "same-origin",
        redirect: "error",
        cache: "no-store",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer " + values.get("token"),
        },
        body: JSON.stringify({
          generation,
          revision: report.revision,
          id: row.id,
          action: values.get("action"),
          assigned: values.get("assigned"),
          handoff: values.get("handoff"),
          mute_minutes: Number(values.get("mute")),
        }),
      });
      if (r.status !== 204) throw Error();
      set("Recorded");
      refresh();
    } catch {
      set(
        "Check operator certificate, token and latest incident revision. Refresh before retrying.",
      );
    }
  }
  return (
    <details>
      <summary>Assign, acknowledge, hand off or mute</summary>
      <form onSubmit={submit}>
        <label>Response<select name="action">
          <option value="acknowledge">Acknowledge and stop escalation</option>
          <option value="assign">Assign responsibility</option>
          <option value="handoff">Hand off and require acknowledgement again</option>
          <option value="mute">Mute temporarily</option>
          <option value="unmute">End mute</option>
        </select></label>
        <label>Owner for assignment or handoff<input name="assigned" maxLength={48} pattern="[a-z][a-z0-9_\-]*" /></label>
        <label>
          Handoff note · no secrets
          <input name="handoff" required maxLength={160} />
        </label>
        <label>
          Mute reminders for minutes
          <input
            type="number"
            min="0"
            max="1440"
            defaultValue="0"
            name="mute"
          />
        </label>
        <label>
          Writer management token
          <input type="password" autoComplete="off" required name="token" />
        </label>
        <button disabled={message === "Saving…"}>Record response</button>
        <span role="status">{message}</span>
      </form>
    </details>
  );
}
export function Incidents({ data, refresh }) {
  const report = data.incidents;
  if (!report) return <p className="muted">Writer monitoring unavailable. Check the site journal configuration or open a standalone report in Continuity.</p>;
  const stale =
    report.unavailable || !(Date.parse(report.checked) <= Date.now()) ||
    Date.now() - Date.parse(report.checked) > 2000 * (report.interval_seconds || 60);
  const open = report.rows.filter((r) => !r.recovered);
  const remind = open.filter((r) => !(Date.parse(r.muted) > Date.now()) && !(Date.parse(r.maintenance_until) > Date.now()));
  const preview = new Set(report.local_preview || []);
  return (
    <details id="incidents" className="daily-card">
      <summary>
        {report.omitted ? "At least " : ""}
        {open.length} unresolved incidents · {remind.length} unmuted ·{" "}
        {stale ? "Evaluation stale" : "Writer journal"}
      </summary>
      {report.omitted > 0 && (
        <p role="alert">
          {report.omitted} earlier records omitted. Review the local journal for
          outstanding conditions.
        </p>
      )}
      <p>
        Incident inbox · last evaluation {at(report.checked)} ·{" "}
        {stale
          ? "Unavailable, last state retained"
          : "Opening and recovery records"}{" "}
        · review optional delivery separately in the operator outbox
      </p>
      <p>
        Last successful snapshot {at(report.last_success)} · every {report.interval_seconds || 60}s
        {report.last_gap && " · last gap " + at(report.last_gap)}
        {report.last_failure && " · last failure " + at(report.last_failure)}
        {report.audit_gap && " · audit gap " + at(report.audit_gap)}
      </p>
      <details>
        <summary>Local notification rehearsal · {stale ? "unavailable" : preview.size + " due"}</summary>
        {!stale && open.filter((r) => preview.has(r.id)).map((r) =>
          <p key={r.id}>#{r.id} {r.scope} · {r.rule} · {r.action}</p>)}
        <p>No messages are sent. Maintenance and temporary mutes suppress reminders. Missing evidence cannot verify recovery.</p>
      </details>
      <details>
        <summary>Local opening and recovery log · latest 512</summary>
        {report.transitions?.length?report.transitions.slice().reverse().map(t=>
          <p key={t.id+"-"+t.state}>#{t.id} · {t.state} · {at(t.at)}</p>):"No retained transitions"}
      </details>
      <details>
        <summary>Routing and escalation history · latest 256 changes</summary>
        {report.routing_history?.slice().reverse().map((h,i)=><p key={i}>
          {at(h.at)} · #{h.id} · {h.action} {h.operator} · {h.decision.owner} → {h.decision.recipient} · {h.decision.reason}
          {h.cancelled&&" · superseded "+h.cancelled.slice(0,12)}
        </p>)}
      </details>
      <details>
        <summary>Routing policy revisions</summary>
        {report.policy_history?.slice().reverse().map((p,i)=><p key={i}>{at(p.at)} · {p.rules} rules · {p.revision}</p>)}
      </details>
      {incidentGroups(report.rows).map(([key, rows]) => (
        <article key={key}>
          <strong>{key}</strong>
          {rows
            .slice()
            .reverse()
            .map((r) => (
              <div key={r.id} className="event-line">
                <b>
                  #{r.id} {r.severity && r.severity + " · "}{r.rule}
                </b>{" "}
                ·{" "}
                {r.recovered
                  ? (stale?"Earlier recovery · refresh required ":"Recovered ") + at(r.recovered)
                  : r.unknown || stale
                    ? "Evidence missing"
                    : r.ack
                      ? "Acknowledged"
                      : "Open"}
                <small>
                  {data.observations_available && <JobEvidenceLink row={r}/>} {r.evidence && <span>{r.evidence} · </span>}
                  {!r.recovered && r.action && <span>{r.action} </span>}
                  {Date.parse(r.maintenance_until) > Date.now() && !r.recovered && <span>Maintenance through {at(r.maintenance_until)} · </span>}
                  Opened {at(r.opened)} · last evidence {at(r.last)} ·{" "}
                  {r.version}
                  {r.prior ? " · recurrence of #" + r.prior : ""} {r.operator}{" "}
                  {r.ack}{" "}{r.note!==r.ack&&r.note}{" "}
                  {r.route?.owner&&<span>Owner {r.route.owner} · {r.route.recipient} · {r.route.reason}
                    {r.route.issued&&" · issued "+at(r.route.issued)}
                    {r.route.next&&" · next review "+at(r.route.next)}
                    {r.route.escalate&&" · tier due "+at(r.route.escalate)}
                    {r.acknowledged_at&&" · acknowledged "+at(r.acknowledged_at)} </span>}
                  {Date.parse(r.muted) > Date.now()
                    ? "Muted until " + at(r.muted)
                    : ""}
                </small>
                {!r.recovered && !stale && data.fleet_policy_generation && (
                  <Response
                    row={r}
                    report={report}
                    generation={data.fleet_policy_generation}
                    refresh={refresh}
                  />
                )}
              </div>
            ))}
        </article>
      ))}
    </details>
  );
}
export function Pressure({ report, host, reading }) {
  if (
    !host.observation_fresh ||
    reading.state !== "current" ||
    !report ||
    report.unavailable
  )
    return null;
  const samples =
    report.samples?.filter(
      (s) =>
        s.host === host.id &&
        s.pool === reading.pool &&
        Date.parse(s.at) <= reading.observed,
    ) ?? [];
  return (
    <p>
      {["bytes", "inodes"].map((key) => {
        const series = new Map(
          samples.map((s) => [Date.parse(s.at), Number(s[key])]),
        );
        series.set(
          reading.observed,
          Number(
            key === "bytes" ? reading.availableBytes : reading.availableInodes,
          ),
        );
        const ms = rateTrend([...series].map(([at, value]) => ({ at, value })));
        return (
          <small key={key}>
            {key} ·{" "}
            {ms == null
              ? "Need three recent decreasing readings"
              : Math.ceil(ms / 60000) +
                " min to zero if current net loss continues"}{" "}
          </small>
        );
      })}
    </p>
  );
}

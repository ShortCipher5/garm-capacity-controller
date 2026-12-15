import React, { useState } from "react";
import { incidentGroups, rateTrend } from "./daily.js";

const at = (x) => (Date.parse(x) ? new Date(x).toLocaleString() : "Unknown");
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
      <summary>Acknowledge or hand off</summary>
      <form onSubmit={submit}>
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
        <button disabled={message === "Saving…"}>Record acknowledgement</button>
        <span role="status">{message}</span>
      </form>
    </details>
  );
}
export function Incidents({ data, refresh }) {
  const report = data.incidents;
  if (!report) return null;
  const stale =
    report.unavailable || Date.now() - Date.parse(report.checked) > 120000;
  const open = report.rows.filter((r) => !r.recovered);
  const remind = open.filter((r) => !(Date.parse(r.muted) > Date.now()));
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
        Local sink · last evaluation {at(report.checked)} ·{" "}
        {stale
          ? "Unavailable, last state retained"
          : "Opening and recovery records"}{" "}
        · external delivery off
      </p>
      {incidentGroups(report.rows).map(([key, rows]) => (
        <article key={key}>
          <strong>{key}</strong>
          {rows
            .slice()
            .reverse()
            .map((r) => (
              <div key={r.id} className="event-line">
                <b>
                  #{r.id} {r.rule}
                </b>{" "}
                ·{" "}
                {r.recovered
                  ? "Recovered " + at(r.recovered)
                  : r.unknown || stale
                    ? "Evidence missing"
                    : r.ack
                      ? "Acknowledged"
                      : "Open"}
                <small>
                  Opened {at(r.opened)} · last evidence {at(r.last)} ·{" "}
                  {r.version}
                  {r.prior ? " · recurrence of #" + r.prior : ""} {r.operator}{" "}
                  {r.ack}{" "}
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

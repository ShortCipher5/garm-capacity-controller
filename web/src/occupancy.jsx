import {PreparationStudy} from "./preparation-study.jsx";
import React, { useState } from "react";
import {
  grouped,
  occupancyHours,
  cleanupEvidence,
  percentile,
  time,
} from "./observation-review.js";
import { recurring } from "./resource-report.js";

export function OccupancyReview({ events, jobs, asOf, Grid, number, partial }) {
  const [slots, change] = useState(""),
    [when, set] = useState("");
  const rows = occupancyHours(events);
  const facts = events.filter((e) => e.confidence !== "inferred");
  const outages = facts.filter((e) => e.kind === "outage");
  const terminal = grouped(
    facts.filter(
      (e) =>
        e.request_id &&
        e.server &&
        ["prepared", "preparation_failed"].includes(e.kind),
    ),
    (e) => JSON.stringify([e.server, e.request_id]),
  ).filter(([, r]) => r.length === 1);
  const success = terminal.filter(([, r]) => r[0].kind === "prepared").length;
  const obligations = cleanupEvidence(events);
  const trace = jobs
    .filter((j) => j.duration)
    .map((j) => ({
      server: j.server,
      profile: j.profile,
      source: "archive",
      repository_id: j.repository,
      started_at: new Date(j.at).toISOString(),
      completed_at: new Date(j.at + j.duration * 1000).toISOString(),
      execution_ns: String(j.duration * 1e9),
      queue:
        j.wait == null
          ? null
          : { basis: "observed_endpoints", nanoseconds: String(j.wait * 1e9) },
    }));
  const windows =
    slots !== "" && when && !partial
      ? recurring(trace, Date.parse(when + "Z"), +slots, asOf)
      : [];
  return (
    <>
      <PreparationStudy {...{events,jobs,asOf,Grid,partial,number}}/>
      <details>
        <summary>Preparation, idle and held capacity</summary>
        <p>
          {terminal.length
            ? success +
              " of " +
              terminal.length +
              " unique preparation outcomes succeeded"
            : "No unambiguous preparation outcomes"}
          . Hits and misses require explicit receipts. Compare waits within the
          same repository, hour and profile before changing preparation.
        </p>
        <Grid
          head={[
            "Repository / UTC hour / size",
            "Strategy",
            "Jobs",
            "Queue P50 / P95 s",
            "Create → available P50 s",
          ]}
          rows={grouped(jobs, (j) =>
            JSON.stringify([
              j.repository,
              new Date(j.at).getUTCHours(),
              j.profile,
              j.strategy,
            ]),
          ).map(([key, list]) => {
            const [repo, hour, profile, strategy] = JSON.parse(key);
            const waits = list.map((j) => j.wait);
            return [
              repo + " / " + hour + ":00 / " + (profile || "—"),
              strategy,
              list.length,
              number(percentile(waits, 0.5)) +
                " / " +
                number(percentile(waits)),
              number(
                percentile(
                  list.map((j) => j.startup),
                  0.5,
                ),
              ),
            ];
          })}
        />
        <p>
          Closed intervals only. Missing sizes and conflicting intervals are
          excluded from resource hours. Compare displacement under Replay
          recorded routes.
        </p>
        {rows.length ? (
          <Grid
            head={[
              "Host / repository",
              "State",
              "Hours",
              "Core h",
              "RAM GiB h",
              "Disk GiB h",
            ]}
            rows={rows.map((r) => [
              r.server + " / " + (r.repo || "—"),
              r.overlap ? "Overlap · review" : r.kind,
              number(r.hours),
              ...r.usage.map(number),
            ])}
          />
        ) : (
          <p>No closed standby or hold intervals in these pages.</p>
        )}
      </details>
      <details>
        <summary>Maintenance and outage history</summary>
        <p>
          Enter a UTC hour in the next week and remaining slots after all
          withdrawals. A known outage, an open outage or missing overlap
          suppresses the four-week comparison. Verify detailed records before
          scheduling.
        </p>
        <label>
          Maintenance UTC
          <input
            type="datetime-local"
            step="3600"
            value={when}
            onChange={(e) => set(e.target.value)}
          />
        </label>
        <label>
          Slots after withdrawals
          <input
            type="number"
            min="0"
            value={slots}
            onChange={(e) => change(e.target.value)}
          />
        </label>
        <p>
          {outages.length} reported outages in these pages. An absent outage
          report cannot establish continuous monitoring.
        </p>
        {!windows.length ? (
          <p>
            Load the full selection and enter the planned hour and slot count.
          </p>
        ) : (
          windows.map((w) => {
            const history = w.history.map((h) => ({
              ...h,
              outage: outages.some(
                (e) =>
                  time(e) < Date.parse(h.at) + 36e5 &&
                  (!e.until || Date.parse(e.until) > Date.parse(h.at)),
              ),
            }));
            return (
              <section key={w.utc}>
                <h4>{w.utc}</h4>
                <Grid
                  head={[
                    "Previous UTC",
                    "Peak",
                    "Seconds over",
                    "Wait max s",
                    "Profiles",
                  ]}
                  rows={history.map((h) => [
                    h.at,
                    h.outage ? "Outage" : h.peak,
                    h.outage ? null : h.overSeconds,
                    h.worstWait,
                    h.profiles.join(", "),
                  ])}
                />
                <p>
                  {w.estimate == null || history.some((h) => h.outage)
                    ? "Collect four comparable weeks without outages"
                    : "Earlier median " +
                      w.estimate +
                      " · later error " +
                      w.error +
                      " slots"}
                </p>
              </section>
            );
          })
        )}
      </details>
      {!!obligations.length && (
        <details>
          <summary>
            Withdrawal receipts ·{" "}
            {obligations.filter((o) => !o.verified).length} unresolved
          </summary>
          <Grid
            head={[
              "Repository",
              "Server",
              "Pool",
              "Original",
              "Provider cleanup",
            ]}
            rows={obligations.map(({ event: e, verified }) => [
              e.repository,
              e.server,
              e.pool,
              e.request_id,
              verified?.occurred_at || "Unconfirmed",
            ])}
          />
          <p>
            Review the writer’s release and current inventory separately. A
            matching historical receipt cannot clear an outstanding charge.
          </p>
        </details>
      )}
    </>
  );
}

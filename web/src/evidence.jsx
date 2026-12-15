import { coverageByRepository } from "./evidence.js";
import React, { useState } from "react";

import {
  phases,
  groupBy,
  stats,
  identity,
  measured,
  backtest,
} from "./evidence.js";

function Grid({ labels, rows }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {labels.map((l) => (
              <th key={l}>{l}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              {r.map((v, k) => (
                <td key={k}>{v ?? "—"}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
export function Evidence({ rows, duration }) {
  const [annotations, tag] = useState({}),
    [target, set] = useState(["", "", ""]);
  const time = (n) => (n == null ? "—" : duration(n));
  const [reruns, include] = useState(false);
  const cohorts = groupBy(
    rows.filter((j) => reruns || j.attempt === "1"),
    (j) =>
      [
        j.source,
        j.repository_id,
        j.workflow_id,
        j.profile || "?",
        j.revision || "?",
        j.attempt,
        annotations[identity(j)] || "?",
      ].join(" · "),
  );
  const aggregate = (list) =>
    Object.entries(phases).map(([label, get]) => {
      const s = stats(list.map(get));
      return [label, s.count, time(s.p50), time(s.p95)];
    });
  return (
    <>
      <details id="phases">
        <summary>Job stages and resource evidence</summary>
        <details>
          <summary>Coverage by repository</summary>
          <p>
            CPU compares only measured intervals with the same share of reserved
            time. Coverage uses known execution time. Memory and disk show the
            largest individual peak relative to that job’s reservation, with
            sample counts. Original group is available only on verified historical assignments.
          </p>
          <Grid
            labels={[
              "Source / repository",
              "Jobs",
              "CPU samples (jobs)",
              "Time covered",
              "CPU / reserved",
              "RAM peak / reserved",
              "Disk peak / reserved",
            ]}
            rows={coverageByRepository(rows)}
          />
        </details>
        <p>
          Exact pairs only. Intervals overlap. Authorization does not establish
          actual machine boot or registration. Missing endpoints are excluded.
        </p>
        <Grid
          labels={["Recorded interval", "Jobs", "Median", "P95"]}
          rows={aggregate(rows)}
        />
        <Grid
          labels={[
            "Source / repository / workflow / run / attempt / job",
            "Server",
            "Profile @ revision",
            "CPU m",
            "RAM MiB",
            "Disk MiB",
            "Workflow revision + matrix leg",
          ]}
          rows={rows.map((j) => {
            const id = identity(j),
              m = measured(j);
            return [
              <details>
                <summary>{id}</summary>
                {aggregate([j])
                  .filter((a) => a[1])
                  .map((a) => (
                    <p key={a[0]}>
                      {a[0]} {a[2]}
                    </p>
                  ))}
              </details>,
              j.server,
              j.profile && j.profile + " @ " + j.revision,
              ...[
                j.allocated_millicpu,
                j.allocated_ram_mib,
                j.allocated_disk_mib,
              ].map(
                (n, i) =>
                  (Number.isFinite(m[i]) ? Math.ceil(m[i]) : "—") +
                  " / " +
                  (n ?? "—"),
              ),
              <input
                aria-label={"Reviewed revision and matrix for " + id}
                maxLength={80}
                value={annotations[id] || ""}
                onChange={(e) => tag({ ...annotations, [id]: e.target.value })}
              />,
            ];
          })}
        />
        <p>
          Observed peaks / reserved. CPU requires 90% coverage. Memory and disk
          are sample peaks. Enter a reviewed workflow revision and matrix leg
          together for each exact job. Missing identities never qualify. Session
          only.
        </p>
        {[
          "Candidate millicores",
          "Candidate RAM MiB",
          "Candidate disk MiB",
        ].map((l, i) => (
          <label key={l}>
            {l}
            <input
              type="number"
              min="1"
              value={target[i]}
              onChange={(e) =>
                set(target.map((v, k) => (i === k ? e.target.value : v)))
              }
            />
          </label>
        ))}
        <label>
          <input
            type="checkbox"
            checked={reruns}
            onChange={(e) => include(e.target.checked)}
          />{" "}
          Include reruns in separate attempt groups
        </label>
        <Grid
          labels={[
            "Workflow · profile · profile revision · attempt · reviewed variant",
            "Distinct runs / jobs",
            "Execution P95",
            "Peak check +20% margin",
          ]}
          rows={cohorts.map(([key, list]) => [
            key,
            new Set(list.map((j) => j.run_id)).size + " / " + list.length,
            time(stats(list.map((j) => j.execution_ns)).p95),
            list.every(
              (j) =>
                j.profile && j.revision && annotations[identity(j)]?.trim(),
            )
              ? backtest(list, target.map(Number))
              : "Identity incomplete",
          ])}
        />
        <p>
          Last independent start held out. Peaks cannot predict elapsed time
          after resizing.
        </p>
      </details>
    </>
  );
}

import React, {useState} from "react";
import {capacityFit} from "./capacity-fit.js";
export function CapacityFit({ hosts, summary }) {
  const [profile, choose] = useState(""),
    [server, select] = useState(""),
    [group, pick] = useState("");
  const profiles = (summary?.profiles ?? []).filter((p) => !p.retired);
  const size = profiles.find((p) => p.name === profile);
  const host = hosts.find((h) => h.id === server);
  const selected = summary.groups?.find((g) => g.id === group);
  const scope = summary.hosts?.find((h) => h.id === server);
  const bounds = [
    ["Fleet", summary.global?.budget, summary.global?.allocated],
    ...(host ? [["Server", scope?.budget, scope?.allocated]] : []),
    ...(selected ? [["Group", selected.limit, selected.charged]] : []),
  ];
  const empty = { cpu_millis: 0, ram_mib: 0, disk_mib: 0, runners: 0 };
  const bound = (charged) => {
    const counts = bounds.map(([, limits, used]) =>
      capacityFit(limits, charged ? used : empty, size),
    );
    if (selected)
      counts.push(
        Number.isSafeInteger(selected.controller_max_runners) &&
          Number.isSafeInteger(selected.live_allocated_runners)
          ? Math.max(
              0,
              selected.controller_max_runners -
                (charged ? selected.live_allocated_runners : 0),
            )
          : null,
      );
    if ((server && !host) || (group && !selected)) return "Refresh selection";
    return counts.includes(null) ? "Unavailable" : Math.min(...counts);
  };
  return (
    <details className="op-fit">
      <summary>Preview capacity by runner profile</summary>
      <p>
        Use saved sizes and the tightest selected budget. For mixed sizes use{" "}
        <a href="#profiles">Runner profiles</a>. Inspect reserves under{" "}
        <a href="#servers">Servers</a>.
      </p>
      <div className="op-tools">
        <label>
          Size{" "}
          <select value={profile} onChange={(e) => choose(e.target.value)}>
            <option value="">Choose size</option>
            {profiles.map((p) => (
              <option key={p.name}>{p.name}</option>
            ))}
          </select>
        </label>
        <label>
          Server{" "}
          <select value={server} onChange={(e) => select(e.target.value)}>
            <option value="">Fleet only</option>
            {hosts.map((h) => (
              <option key={h.id}>{h.id}</option>
            ))}
          </select>
        </label>
        <label>
          Shared group{" "}
          <select value={group} onChange={(e) => pick(e.target.value)}>
            <option value="">No group constraint</option>
            {summary.groups?.map((g) => (
              <option value={g.id} key={g.id}>
                {g.name || g.id}
              </option>
            ))}
          </select>
        </label>
      </div>
      {!profiles.length ? (
        <p>No saved sizes in this read. Inspect profiles before planning.</p>
      ) : (
        size && (
          <p>
            {host && selected && !selected.hosts?.includes(host.id) ? (
              "Server is outside this group. Choose another member."
            ) : (
              <>
                Theoretical maximum <b>{bound(false)}</b> · Remaining after
                charges <b>{bound(true)}</b> · Usable placements require a
                fresh, job-specific decision.
              </>
            )}
          </p>
        )
      )}
      <small>
        Arithmetic only. Zero disk limit leaves storage unbounded in policy.
        Physical space, qualified slots, pool caps, inventory and exact routing
        still apply.
      </small>
    </details>
  );
}

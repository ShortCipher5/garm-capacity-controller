import React, { useState } from "react";
import { digest } from "./operator-preferences.js";
const storage = "garm.route.views.v1";
const empty = { group: "", server: "", profile: "", repository: "", window: "" };
function load() {
  try {
    const rows = JSON.parse(localStorage.getItem(storage) || "[]");
    if (Array.isArray(rows))
      return rows
        .filter(
          (r) =>
            typeof r?.name === "string" &&
            /^[a-zA-Z0-9 _-]{1,32}$/.test(r.name),
        )
        .slice(0, 12);
  } catch {}
  return [];
}
export const matchesRoute = (r, f) =>
  (!f.window || r.waitAgeMinutes<=Number(f.window)) &&
  (!f.group || r.groups.some((g) => g.id === f.group)) &&
  (!f.server || f.server === r.id) &&
  (!f.profile || r.p.size_profile === f.profile) &&
  (!f.repository || r.repo.repository_id === f.repository);
export function FleetViews({ options, value, onChange }) {
  const [saved, update] = useState(load),
    [name, type] = useState(""),
    [message, tell] = useState("");
  const current = React.useRef(null);
  current.current = options;
  const choices = {
    window: new Map([["15","Wait in last 15 minutes"],["60","Wait in last hour"],["1440","Wait in last day"]]),
    group: new Map(
      options.flatMap((r) => r.groups.map((g) => [g.id, g.name || g.id])),
    ),
    server: new Map(options.filter((o) => o.id).map((r) => [r.id, r.id])),
    profile: new Map(
      options
        .filter((o) => o.p.size_profile)
        .map((r) => [r.p.size_profile, r.p.size_profile]),
    ),
    repository: new Map(
      options.map((r) => [
        r.repo.repository_id,
        r.repo.name || r.repo.repository_id,
      ]),
    ),
  };
  const results = options.filter((r) => matchesRoute(r, value));
  async function save() {
    try {
      if (!results.length || !/^[a-zA-Z0-9 _-]{1,32}$/.test(name.trim()))
        throw Error();
      const row = { name: name.trim(), site:await digest([location.origin]) };
      for (const k in empty) if (value[k]) row[k] = await digest([k, value[k]]);
      const next = [row, ...saved.filter((s) => s.name !== row.name)];
      if (next.length > 12) throw Error();
      localStorage.setItem(storage, JSON.stringify(next));
      update(next);
      tell("Saved current route filters only.");
    } catch {
      tell("Use a private browser, a short alias and at most twelve views.");
    }
  }
  async function restore(row) {
    try {
      if(row.site!==await digest([location.origin])) throw Error();
      const f = { ...empty };
      for (const k in empty)
        if (row[k]) {
          for (const id of choices[k].keys())
            if ((await digest([k, id])) === row[k]) {
              f[k] = id;
              break;
            }
          if (!f[k]) throw Error();
        }
      if (options!==current.current || !options.some((o) => matchesRoute(o, f))) throw Error();
      onChange(f);
      tell("Applied to current routes only.");
    } catch {
      onChange(empty);
      tell("Saved route unavailable. Read capacity and check permissions.");
    }
  }
  return (
    <>
      <details>
        <summary>Filter and save current routes</summary>
        <p>
          Current mapping only. Window uses the latest writer wait per route at snapshot time. History and impact calculations keep their own
          scope. Only aliases and filter fingerprints are saved in this browser.
        </p>
        {Object.keys(empty).map((k) => (
          <label key={k}>
            Route {k}
            <select
              value={value[k] || ""}
              onChange={(e) => onChange({ ...value, [k]: e.target.value })}
            >
              <option value="">All</option>
              {Array.from(choices[k]).map(([id, label]) => (
                <option key={id} value={id}>
                  {label}
                </option>
              ))}
            </select>
          </label>
        ))}
        <label>
          Route alias
          <input
            maxLength={32}
            value={name}
            onChange={(e) => type(e.target.value)}
          />
        </label>
        <button type="button" onClick={save}>
          Save route view
        </button>
        {saved.map((s) => (
          <button type="button" key={s.name} onClick={() => restore(s)}>
            Review {s.name}
          </button>
        ))}
        <button
          type="button"
          onClick={() => {
            try {
              localStorage.removeItem(storage);
              update([]);
              onChange(empty);
              tell("Route preferences cleared.");
            } catch {
              tell("Storage unavailable.");
            }
          }}
        >
          Clear saved routes
        </button>
        <p role="status">{message}</p>
      </details>
      {Object.values(value).some(Boolean) && (
        <p>
          {results.length
            ? results.length + " matching routes"
            : "No matching route. Check current membership or the selected wait window."}{" "}
          <button type="button" onClick={() => onChange(empty)}>
            Show all repositories
          </button>
        </p>
      )}
    </>
  );
}

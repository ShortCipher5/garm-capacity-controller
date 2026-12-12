import React from "react";

const states = [
  ["active", "Active"],
  ["idle", "Idle"],
  ["provisioning", "Provisioning"],
  ["retiring", "Retiring"],
  ["held", "Held"],
  ["reserved", "Reserved"],
  ["other", "Other"],
];

export function completeRunnerStates(host) {
  const counts = host.runner_states;
  return counts && states.every(([key]) => Number.isSafeInteger(counts[key]) && counts[key] >= 0) &&
    states.reduce((total, [key]) => total + counts[key], 0) === host.allocated.runners;
}

export function ServerRunnerStates({ host }) {
  const counts = host.runner_states;
  const complete = completeRunnerStates(host);
  return <section className="server-runner-states" aria-label="Recorded runner states">
    <h3>Recorded runner states</h3>
    {complete ? <>
      <dl className="server-runner-counts">
        {states.filter(([key]) => key !== "other" || counts.other > 0).map(([key, label]) => <div key={key}>
          <dt>{label}</dt><dd>{counts[key].toLocaleString()}</dd>
        </div>)}
      </dl>
      <p className="muted">Held slots include failed or uncertain allocations. Reserved slots have been set aside for future runners.</p>
    </> : <p className="muted">Runner-state breakdown unavailable.</p>}
  </section>;
}

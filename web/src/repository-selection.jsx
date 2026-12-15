import React, {createContext, useContext, useEffect, useState} from "react";

// Session-local display and draft input only. No credentials, review tokens,
// or selection data cross console origins.
const Selection = createContext({plan: [], setPlan: undefined});
export const useRepositorySelection = () => useContext(Selection);

export function RepositorySelection({enabled, children}) {
  const [plan, setPlan] = useState([]);
  useEffect(() => { if (!enabled) setPlan([]); }, [enabled]);
  return <Selection.Provider value={{plan: enabled ? plan : [], setPlan}}>
    {children}
  </Selection.Provider>;
}

export function matchesHandoff(row, receipt) {
  return row.id === receipt.github_id && row.owner_id === receipt.github_owner_id &&
    row.owner === receipt.owner && row.name === receipt.name;
}

export function SelectedPools({group, groups, repositories, saved, change}) {
  const {plan} = useRepositorySelection();
  if (!plan.length) return null;
  const parent = group.parent_id && groups.find(g => g.id === group.parent_id);
  const selected = plan.map(row => repositories.find(r => r.id === row.registration));
  const pools = selected.flatMap(repo => repo?.pools.map(p => p.id) || []);
  const missing = selected.some(repo => !repo?.pools.length ||
    !saved.repositories.some(r => r.id === repo.id && r.pools.length === repo.pools.length && repo.pools.every(p => r.pools.some(s => s.id === p.id))));
  const outside = group.parent_id && selected.some(repo => repo && !parent?.repositories.includes(repo.id) &&
    repo.pools.some(p => !parent?.pools.includes(p.id)));
  const conflicts = groups.some(g => g.id !== group.id && Boolean(g.parent_id) === Boolean(group.parent_id) &&
    (g.repositories.some(id => selected.some(repo => repo?.id === id)) || g.pools.some(id => pools.includes(id))));
  const additions = selected.flatMap(repo => !repo || group.repositories.includes(repo.id) ? [] :
    repo.pools.map(p => p.id).filter(id => !group.pools.includes(id)));
  const issue = plan.some(row => !row.registration) ? "Check each selected repository’s verified link in Servers."
    : missing ? "Link the disabled pools and reload the saved policy before assigning them."
    : outside ? "Some selected pools are outside this commissioned group."
    : conflicts ? "Some selected pools already belong to another group. Review membership before moving them."
    : "";
  return <div>
    <p>Selected repositories: {plan.map(row => row.owner + "/" + row.name).join(", ")}</p>
    {issue ? <p>{issue}</p> : additions.length ? <>
      <p>Include these current pools only: {additions.join(", ")}. Review servers and ceilings before saving.</p>
      <button type="button" onClick={() => change([...group.pools, ...additions], additions.map(pool=>({pool,group:group.id,origin:plan[selected.findIndex(r=>r.pools.some(p=>p.id===pool))]})))}>Assign selected pools to this draft group</button>
    </> : <p>All selected pools are in this draft group.</p>}
  </div>;
}

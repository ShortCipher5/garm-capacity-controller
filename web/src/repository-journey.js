import {repositoryTransitions} from "./broker-policy-assistance.js";

// Refetch only from the configured console. Saved associations are hints,
// never confirmations. Old names and approvals are never sent to GARM.
export const resumeFields = ({id, owner_id, owner, name, registration, handoffTarget, scoped}) =>
  ({id, owner_id, owner, name, registration, handoffTarget, scoped});
export async function checkListing(row, read, signal) {
  const result = await read({id:row.id, signal});
  if (!["id","owner_id","owner","name"].every(k=>row[k]===result.repository[k])) return "identity changed";
  if(result.archived || result.disabled) return "archived or disabled";
  return "";
}
export async function checkRegistration(row, credential, signal) {
  if (!row.handoffTarget || !row.registration || !/^[0-9a-f]{64}$/.test(credential)) return false;
  const response = await fetch("/admin/api/v1/incus-setup/repository-handoff/status", {
    method:"POST", signal, redirect:"error", cache:"no-store", credentials:"omit",
    headers:{Authorization:"Bearer "+credential,"Content-Type":"application/json",Accept:"application/json"},
    body:JSON.stringify({target:row.handoffTarget,...(row.scoped?{repository_id:row.registration}:{})}),
  });
  if(!response.ok)return false;
  const v=await response.json();
  return v.status==="linked_verified_native_registration" && v.target===row.handoffTarget &&
    v.repository_id===row.registration && v.github_id===row.id && v.github_owner_id===row.owner_id &&
    v.owner===row.owner && v.name===row.name && Number.isFinite(Date.parse(v.observed_at)) ? v.observed_at : false;
}
export function dependencies(row, scenario) {
  const repo=row.registration && scenario?.scaling?.repositories?.find(r=>r.repository_id===row.registration);
  const pools=repo?.pools?.map(p=>p.pool_id);
  const groups=scenario?.scaling?.groups?.filter(g=>g.pools?.some(p=>pools?.includes(p)));
  const jobs=scenario?.activity?.rows?.filter(j=>j.repo===row.id);
  const lanes=scenario?.data?.fleet_summary?.recent_lanes?.filter(l=>pools?.includes(l.pool)&&l.repository_id===row.id);
  const scopes=scenario?.scopes?.revision===scenario?.scaling?.broker_policy_revision ?
    scenario?.scopes?.scopes?.filter(s=>s.repository_id===row.registration&&pools?.includes(s.pool_id)):undefined;
  return {repo,pools,groups,jobs,lanes,scopes};
}
export async function reviewChecklist(saved, listing, read, credential, signal) {
  if(!Array.isArray(saved)||!saved.length||saved.length>1000||new Set(saved.map(r=>r.id)).size!==saved.length)throw Error();
  const changes=repositoryTransitions(saved,listing);
  const accepted=[], progress=[];
  for(const [i,row] of saved.entries()){
    if(signal.aborted)throw Error();
    let state=changes[i].state;
    if(state==="unchanged"){
      try {state=await checkListing(row,read,signal);} catch {state="access unverified";}
      if(!state){
        const fresh=listing.find(r=>r.id===row.id);
        let at;
        if(row.registration && credential){
          try {at=await checkRegistration(row,credential,signal);}catch {at=false;}
        }
        if(at){
          accepted.push({...fresh,registration:row.registration,registrationObservedAt:at,
            handoffTarget:row.handoffTarget,scoped:row.scoped});
          state="registration verified again";
        }else{
          accepted.push(fresh);
          state=row.registration?"previous handoff needs verification":"waiting for first handoff";
        }
      }
    }
    progress.push({...changes[i],state,origin:row});
  }
  return {accepted,progress};
}

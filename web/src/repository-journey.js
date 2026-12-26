import {linkUUID,readStockHandoff} from "./stock-handoff.js";
import {repositoryTransitions} from "./broker-policy-assistance.js";

// Refetch only from the configured console. Saved associations are hints,
// never confirmations. Old names and approvals are never sent to GARM.
export const resumeFields = ({id, owner_id, owner, name, registration, handoffTarget, scoped}) =>
  ({id, owner_id, owner, name, registration, handoffTarget, scoped});

// Retain an earlier receipt locator in the encrypted copy only. A fresh
// catalog row can be selected without a verified native handoff.
export function checklistFields(plan, progress) {
  const prior = new Map(progress.map(r=>[r.id,r.origin]));
  const saved = plan.map(row=>{
    const old = prior.get(row.id);
    prior.delete(row.id);
    if (!row.registration && old?.registration &&
        old.owner_id===row.owner_id && old.owner===row.owner && old.name===row.name) {
      return resumeFields(old);
    }
    return resumeFields(row);
  });
  return saved.concat([...prior.values()].map(resumeFields));
}

export async function checkListing(row, read, signal) {
  const result = await read({id:row.id, signal});
  if (!["id","owner_id","owner","name"].every(k=>row[k]===result.repository[k])) return "identity changed";
  if(result.archived || result.disabled) return "archived or disabled";
  return "";
}
const linkWindowMs = 120000;
const clockToleranceMs = 30000;
export async function checkRegistration(row, credential, signal) {
  if (typeof row.handoffTarget!=="string" || !/^[A-Za-z0-9_-]{1,64}$/.test(row.handoffTarget) ||
      !linkUUID(row.registration) || typeof row.scoped!=="boolean" || !/^[0-9a-f]{64}$/.test(credential)) return false;
  const started=Date.now();
  const response = await fetch("/admin/api/v1/incus-setup/repository-handoff/status", {
    method:"POST", signal, redirect:"error", cache:"no-store", credentials:"omit",
    headers:{Authorization:"Bearer "+credential,"Content-Type":"application/json",Accept:"application/json"},
    body:JSON.stringify({target:row.handoffTarget,...(row.scoped?{repository_id:row.registration}:{})}),
  });
  if(response.status!==200)return false;
  const target={target_id:row.handoffTarget,commissionedRepository:row.registration};
  const v=readStockHandoff(await response.json(),target,"linked_verified_native_registration");
  if (!v || signal?.aborted || v.github_id!==row.id || v.github_owner_id!==row.owner_id ||
      v.owner!==row.owner || v.name!==row.name) return false;
  const now=Date.now(), observed=Date.parse(v.observed_at);
  return now>=started && now-started<=linkWindowMs && now-observed<=linkWindowMs &&
    observed>=started-clockToleranceMs && observed<=now+clockToleranceMs ? v.observed_at : false;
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
  // A long catalog read may outlive an earlier observation. Retain only
  // discovery for any link whose review window has already expired.
  const now=Date.now();
  for (const [index,row] of accepted.entries()) {
    if (row.registration && (now-Date.parse(row.registrationObservedAt)>linkWindowMs ||
        Date.parse(row.registrationObservedAt)>now+clockToleranceMs)) {
      accepted[index]=listing.find(item=>item.id===row.id);
      progress.find(item=>item.id===row.id).state="previous handoff needs verification";
    }
  }
  return {accepted,progress};
}

import {validateTargets} from "./queue-targets.js";
import { saveFleetChange } from "./fleet-policy-client.js";
import {validateBrokerStatus} from "./broker-status.js";
const uuid = v => typeof v === 'string' && v !== '00000000-0000-0000-0000-000000000000' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
const count = v => Number.isSafeInteger(v) && v >= 0 && v <= 1000000;
export function validateBrokerPolicy(p) {
  if (!p || !Number.isSafeInteger(p.revision) || p.revision < 0 || p.revision >= Number.MAX_SAFE_INTEGER || !Array.isArray(p.repositories) || p.repositories.length > 1000) throw new Error('Invalid advisory policy.');
  if (p.placement !== undefined && !["default","preserve_sole_fits","first_compatible","best_fit","balanced","shortest_completion","lowest_cost"].includes(p.placement)) throw new Error("Unknown placement strategy.");
  const repos = new Set(), pools = new Set();
  for (const [i, r] of p.repositories.entries()) {
    const at = `Invalid repository policy (row ${i + 1})`;
    if (!r || !uuid(r.id)) throw new Error(`${at}: enter a nonzero lowercase GARM repository UUID.`);
    if (repos.has(r.id)) throw new Error(`${at}: repository UUID is already used in this draft.`);
    if (r.priority !== undefined && !count(r.priority)) throw new Error(`${at}: priority must be a whole number from 0 to 1000000.`);
    if (!Number.isInteger(r.weight) || r.weight < 1 || r.weight > 4294967295) throw new Error(`${at}: fairness weight must be a whole number from 1 to 4294967295.`);
    if (!count(r.max_runners)) throw new Error(`${at}: runner cap must be a whole number from 0 to 1000000.`);
    if (!Array.isArray(r.pools)) throw new Error(`${at}: pool list is missing or invalid.`);
    repos.add(r.id);
    for (const [j, pool] of r.pools.entries()) {
      const poolAt = `Repository row ${i + 1}, pool row ${j + 1}`;
      if (!pool || !uuid(pool.id)) throw new Error(`${poolAt}: enter a nonzero lowercase GARM pool UUID.`);
      if (pools.has(pool.id)) throw new Error(`${poolAt}: pool UUID is already used in this draft.`);
      if (!count(pool.max_runners) || pool.max_runners > r.max_runners) throw new Error(`${poolAt}: runner cap must be a whole number from zero to the repository cap.`);
      if (!count(pool.warm_idle) || pool.warm_idle > pool.max_runners) throw new Error(`${poolAt}: warm idle target must be a whole number from zero to the pool cap.`);
      const prepared = pool.min_prepared === undefined ? 0 : pool.min_prepared;
      if (!count(prepared) || prepared > 1 || prepared > pool.max_runners || (prepared && pool.warm_idle)) throw new Error(`${poolAt}: prepared minimum must be 0 or 1 within the pool cap and requires zero warm idle.`);
      pools.add(pool.id);
      if (pools.size > 1000) throw new Error('Too many pools.');
    }
  }
  if(p.placement_model!==undefined){
    const m=p.placement_model, seen=new Set();
    if(m?.version!==1 || !/^[A-Z]{3}$/.test(m.currency) || !Array.isArray(m.routes) || m.routes.length>1000) throw Error("Choose a three-letter currency and version 1 estimates.");
    for(const r of m.routes){
      const key=r.pool+"/"+r.host;
      const valid=(n,min,max)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
      if(seen.has(key)||!pools.has(r.pool)||![r.profile,r.host].every(x=>typeof x==="string"&&/^[a-zA-Z0-9_-]{1,128}$/.test(x))||!valid(r.completion_seconds,1,2592000)||!valid(r.cost_micros,0,1e12)||!valid(r.valid_until,1,7258118400)) throw Error("Check route identities, unique pool and host, cost, duration and expiry.");
      seen.add(key);
    }
  }
  if (p.groups !== undefined) {
    if (!Array.isArray(p.groups) || p.groups.length > 128) throw new Error('Invalid server group list.');
    const groups=new Set(), outerRepos=new Set(), outerPools=new Set(), subRepos=new Set(), subPools=new Set();
    const add=(s,id)=>{if(s.has(id)) throw new Error('Each repository or pool can belong to one group.'); s.add(id);};
    const byRepo=new Map(p.repositories.map(r=>[r.id,r.pools]));
    for(const g of p.groups){
      if(!g || !uuid(g.id) || groups.has(g.id) || typeof g.name!=='string' || !g.name.trim() || g.name.trim()!==g.name || new TextEncoder().encode(g.name).length>80 || /[\x00-\x1f\x7f]/.test(g.name)) throw new Error('Each group needs a valid unique ID and name.');
      if ([g.priority,g.weight].some(value=>value!==undefined && (!count(value) || (g.parent_id && value!==0)))) throw new Error("Only outer groups can set priority and weight. Use whole numbers from 0 to 1000000.");
      groups.add(g.id);
      const parent=g.parent_id ? p.groups.find(row=>row.id===g.parent_id) : null;
      if (g.parent_id && (!parent || parent.parent_id)) throw new Error("Choose a commissioned parent group.");
      if (parent && (!Array.isArray(g.hosts) || !g.hosts.every(host=>parent.hosts.includes(host)))) throw new Error("Select servers in the parent group.");
      const repoSet=parent ? subRepos : outerRepos, poolSet=parent ? subPools : outerPools;
      if (g.profile_limits != null && (!g.profile_limits || typeof g.profile_limits !== "object" || Array.isArray(g.profile_limits) || Object.keys(g.profile_limits).length > 128 || Object.entries(g.profile_limits).some(([name, limit]) => !/^[a-z0-9-]{1,64}$/.test(name) || !count(limit)))) throw new Error('Profile caps must be whole runner counts from 0 to 1000000.');
      if(!g.limit || !['cpu_millis','ram_mib','runners'].every(k=>Number.isSafeInteger(g.limit[k]) && g.limit[k]>=0) || !count(g.limit.runners) || (!Number.isSafeInteger(g.limit.disk_mib??0) || (g.limit.disk_mib??0)<0)) throw new Error('Group ceilings must be whole, nonnegative values.');
      if(!Array.isArray(g.hosts)||!g.hosts.length||g.hosts.length>256||!Array.isArray(g.repositories)||!Array.isArray(g.pools)||g.repositories.length+g.pools.length>1000) throw new Error('Select at least one server and valid group membership.');
      const hostSet = new Set();
      for(const id of g.hosts){if(typeof id!=='string'||!id)throw new Error('Invalid group server.');if(hostSet.has(id))throw new Error("A server is listed twice in a group.");hostSet.add(id);}
      for(const id of g.repositories){if(!repos.has(id))throw new Error('Group references a repository absent from this draft.');add(repoSet,id);for(const pool of byRepo.get(id))add(poolSet,pool.id);}
      if (parent) {
        const allowed=new Set([...parent.pools,...parent.repositories.flatMap(id=>(byRepo.get(id)||[]).map(p=>p.id))]);
        if (g.pools.some(id=>!allowed.has(id)) || g.repositories.some(id=>(byRepo.get(id)||[]).some(p=>!allowed.has(p.id)))) throw new Error('Select pools in the parent group.');
      }
      for(const id of g.pools){if(!pools.has(id))throw new Error('Group references a pool absent from this draft.');add(poolSet,id);}
    }
  }
  validateTargets(p);
  return p;
}
export function validateBrokerView(v) {
  if (!v || v.advisory_only !== true || typeof v.writes_enabled !== 'boolean') throw new Error('Unsupported advisory policy response.');
  validateBrokerPolicy(v.policy);
  const eligible = v.preparation_eligible_pools ?? [];
  const bound = v.workflow_bound_pools ?? [];
  const ids = new Set(v.policy.repositories.flatMap(repo => repo.pools.map(pool => pool.id)));
  if (!Array.isArray(bound) || !Array.isArray(eligible) || eligible.some(id =>
    v.concurrent_dir_pools !== true || !ids.has(id) || !bound.includes(id))) throw new Error('Invalid preparation eligibility.');
  if (v.status !== undefined) validateBrokerStatus(v.status, v.policy);
  return v;
}
export function validateBrokerSaveInput(token, policy) {
  validateBrokerPolicy(policy);
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error('Enter the separate 64-character management token.');
}
export class PolicyConflict extends Error {}
export async function saveBrokerPolicy(token, policy, /** @type {import("./client.js").FetchOptions & {fleetGeneration?: number, operationId?:string}} */ { signal, fleetGeneration, operationId, fetcher = globalThis.fetch } = {}) {
  validateBrokerSaveInput(token, policy);
  if (fleetGeneration) return saveFleetChange(token, fleetGeneration, { policy }, { signal, operationId, fetcher });
  let response;
  try { response = await fetcher('/admin/api/v1/broker-policy', { method:'PUT', headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:JSON.stringify(policy),credentials:'omit',cache:'no-store',redirect:'error',signal }); }
  catch { throw new Error('Save outcome unknown. Reload policy before another edit. No automatic retry was made.'); }
  if (response.status === 409) throw new PolicyConflict('Policy changed. Reload and review before saving.');
  if (response.status === 422) throw new Error('Membership not changed. Affected members need a fresh reconciliation and no retained charges. Reload and review.');
  if (!response.ok) throw new Error('Policy save not confirmed. Reload before another edit.');
  let result; try { result = await response.json(); } catch { throw new Error('Save outcome unknown. Reload policy.'); }
  if (result.saved !== true || result.advisory_only !== true || result.revision !== policy.revision + 1) throw new Error('Save confirmation unavailable. Reload policy.');
}

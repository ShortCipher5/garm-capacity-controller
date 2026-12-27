import {validateBrokerPolicy} from './broker-policy-client.js';

function changes(before,after,fields){
 return fields.filter(([key])=>before?.[key]!==after?.[key])
  .map(([key,label])=>({label,before:before?.[key],after:after?.[key]}));
}
const repoFields=[['priority','Scheduling priority'],['weight','Fairness weight'],['max_runners','Repository runner cap']];
const poolFields=[['max_runners','Pool runner cap'],['warm_idle','Warm idle target'],['min_prepared','Prepared minimum']];

function byID(before,after){
 const previous=new Map(before.map(row=>[row.id,row])),next=new Map(after.map(row=>[row.id,row]));
 return [...new Set([...previous.keys(),...next.keys()])].map(id=>[id,previous.get(id),next.get(id)]);
}

export function brokerPolicyDraftReview(saved,draft,stale){
 if(!saved||!draft||stale||saved.revision!==draft.revision)return {state:'stale',rows:[]};
 try{validateBrokerPolicy(draft);}catch{return {state:'invalid',rows:[]};}
 const rows=[];
 const placement=p=>p.placement==="preserve_sole_fits"?"Preserve sole fits":p.placement && p.placement!=="default"?p.placement:"Default";
 const targets=p=>JSON.stringify(p.queue_targets);
 if(targets(saved)!==targets(draft))rows.push({repository:"Fleet",fields:[{label:"Queue targets",before:targets(saved),after:targets(draft)}]});
 const estimates=p=>JSON.stringify(p.placement_model);
 if(estimates(saved)!==estimates(draft))rows.push({repository:"Fleet",fields:[{label:"Placement estimates",before:estimates(saved),after:estimates(draft)}]});
 if(placement(saved)!==placement(draft))rows.push({repository:"Fleet",fields:[{label:"Queued job placement",before:placement(saved),after:placement(draft)}]});
 for(const [repository,before,after] of byID(saved.repositories,draft.repositories)){
  const repoChanges=changes(before,after,repoFields);
  if(repoChanges.length)rows.push({repository,fields:repoChanges});
  for(const [pool,oldPool,newPool] of byID(before?.pools||[],after?.pools||[])){
   const targets = p => p && ({min_prepared:0,...p});
   const poolChanges=changes(targets(oldPool),targets(newPool),poolFields);
   if(poolChanges.length)rows.push({repository,pool,fields:poolChanges});
  }
 }
 for(const [id,before,after] of byID(saved.groups||[],draft.groups||[])){
  const summary=g=>g?JSON.stringify({parent:g.parent_id,name:g.name,priority:g.priority??0,weight:g.weight??0,hosts:[...g.hosts].sort(),repositories:[...g.repositories].sort(),pools:[...g.pools].sort(),cpu:g.limit.cpu_millis,ram:g.limit.ram_mib,disk:g.limit.disk_mib??0,profiles:Object.entries(g.profile_limits||{}).sort(),slots:g.limit.runners}):undefined;
  const a=summary(before),b=summary(after);
  if(a!==b)rows.push({repository:'Server group '+id,fields:[{label:'Group policy',before:a,after:b}]});
 }
 return {state:rows.length?'changed':'unchanged',rows};
}


// Display only: the sum of soft pool targets is not a per-repository floor.
// A cleared or otherwise invalid draft input must not be treated as zero.
export function warmIdleDraftTotal(pools) {
 if (!Array.isArray(pools) || pools.length > 1000) return null;
 let total = 0;
 for (const p of pools) {
  if (!Number.isSafeInteger(p?.max_runners) || p.max_runners < 0 || p.max_runners > 1000000 ||
      !Number.isSafeInteger(p.warm_idle) || p.warm_idle < 0 || p.warm_idle > p.max_runners) return null;
  total += p.warm_idle;
 }
 return total;
}

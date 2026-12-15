export function checks(data,hosts,summary,scopes){
  const result=[];
  const row=(key,scope,state,owner,next,at=data.observed_at)=>result.push({key,scope,state,owner,next,at});
  row("site","Site",data.admission_ready&&!data.guarded_inventory_hold?"observed":"blocked","Writer operator","Inspect admission and the complete inventory");
  row("release","Release","external","Site reviewer","Pin the installed build, release and site separately");
  row("image","Image","external","Host operator","Check signed image and boot evidence");
  if(!hosts.length)row("hosts","Servers","dependent","Host operator","Inspect a commissioned target");
  for(const h of hosts){
    const blocked=h.backend_binding_status!=="bound_observation"||!h.observation_fresh||!h.last_observed_healthy||h.new_claims_paused;
    row("h"+h.id,"Server",blocked?"blocked":"observed","Host operator",blocked?"Check connection, health and pause":"Verify host reserves and independent custody",h.observed_at);
    if(h.runner_states?.held>0)row("held"+h.id,"Retained capacity","blocked","Writer operator","Resolve original outcome before reuse");
  }
  for(const p of data.pools){
    const policy=summary?.repositories?.flatMap(r=>r.pools||[]).find(x=>x.pool_id===p.id);
    row("p"+p.id,"Pool",!policy?"dependent":policy.placement_hold||!policy.size_profile||!policy.upstream_garm?.enabled?"blocked":"observed",
      "GARM operator","Read mappings and confirm native settings",summary?.observed_at);
  }
  for(const r of summary?.repositories||[]){
    const review=r.charge_attribution==="incomplete"||!r.pools?.length||!r.controller_max_runners;
    row("r"+r.repository_id,"Repository",r.placement_hold?"blocked":review?"review":"observed","Repository owner","Check registration, workflow scope and cap",summary.observed_at);
  }
  for(const g of summary?.groups||[])row("g"+g.id,"Group",g.placement_hold||g.over_limit_new_placements_stopped?"blocked":"review",
    "Policy operator","Check parent limits, size caps and host membership",summary.observed_at);
  if(!data.pools.length)row("pools","Pool","dependent","GARM operator","Read back disabled pool enrollment");
  row("workflow","Workflow","external","Repository owner","Confirm the approved numeric workflow and current execution authority");
  if(scopes&&((data.fleet_policy_generation&&scopes.generation!==data.fleet_policy_generation)||(summary?.broker_policy_revision!==undefined&&scopes.revision!==summary.broker_policy_revision))){
    row("revision","Writer revision","blocked","Writer operator","Refresh the overview, capacity and commissioned pools");
    scopes=null;
  }
  for(const s of scopes?.scopes||[])row(JSON.stringify([s.host,s.pool_id,s.group_id]),"Route",["placements_enabled","first_birth_enabled"].includes(s.status)?"observed":"review",
    "Writer operator","Check commissioned scope revision and placement status");
  const lanes=data.fleet_summary?.recent_lanes||[];
  row("birth","First allocation",lanes.length?"review":"unobserved","Site reviewer",lanes.length?"Correlate original receipts with the installed build":"Await authorized evidence under #948");
  return result;
}
export function changes(previous,current){
  const baseline=new Map(previous.map(r=>[r.key,r]));
  return [...current.map(r=>({...r,change:!baseline.has(r.key)?"new":baseline.get(r.key).state===r.state?"unchanged":
    r.state==="observed"?"observed after "+baseline.get(r.key).state:"was "+baseline.get(r.key).state})),
    ...previous.filter(p=>!current.some(c=>p.key===c.key)).map(p=>({...p,state:"unconfirmed",change:"Absent from latest read. Verify separately."}))];
}

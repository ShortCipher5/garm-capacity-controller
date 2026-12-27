// A bounded projection for the console. Never issue grants or infer physical
// capacity from unreserved ledger space.
export const dimensions = ["cpu_millis","ram_mib","disk_mib","runners"];
const labels = ["CPU","RAM","disk","slots"];
export function activeRows(attempts) {
  return attempts.flatMap(a=>a.jobs.filter(j=>["queued","running"].includes(j.status)).map(j=>({
    source:a.source,repo:a.repository_id,workflow:a.workflow_id,run:a.run_id,attempt:a.attempt,
    job:j.id,state:j.status,span:j.waiting || j.elapsed,
  }))).sort((a,b)=>Number(b.span?.nanoseconds ?? -1)-Number(a.span?.nanoseconds ?? -1));
}
export function elapsed(span){
  if (!span) return "Unknown";
  const s=Math.floor(Number(span.nanoseconds)/1e9);
  return (span.basis==="observed_lower_bound"?"≥ ":"")+(s>=60?Math.floor(s/60)+"m ":"")+(s%60)+"s";
}
export function matchWait(row,waits,rows) {
  const same = r=>r.job===row.job && r.repo===row.repo && r.workflow===row.workflow;
  if(rows.filter(same).length!==1)return [];
  return (waits||[]).filter(w=>w.job_id===row.job && w.workflow_id===row.workflow && w.repository_id===row.repo).sort((a,b)=>Date.parse(b.observed_at)-Date.parse(a.observed_at));
}
export function readings(sample,now){
  if(!sample || sample.observed_unix_ms>now || now-sample.observed_unix_ms>180000)return [];
  const used=(free,total)=>Number.isSafeInteger(free)&&total>0&&free<=total?100*(1-free/total):undefined;
  return [sample.cpu_nonidle_bp===undefined?undefined:sample.cpu_nonidle_bp/100,
    used(sample.available_ram_kib,sample.ram_kib),used(sample.available_root_kib,sample.root_kib)];
}
const count=n=>Number.isSafeInteger(n)&&n>=0;
function capacity(scope,limit,charged,size,reasons) {
  let fit=Infinity;
  dimensions.forEach((k,i)=>{
    if(k==="disk_mib" && limit?.[k]===0)return;
    if(!count(limit?.[k]) || !count(charged?.[k]) || !count(size?.[k]) || !size[k]){
      reasons.push(scope+" "+labels[i]+" unverified");return;
    }
    const slots=Math.floor((limit[k]-charged[k])/size[k]);
    if(slots<1)reasons.push(scope+" "+labels[i]+" limit");
    fit=Math.min(fit,slots);
  });
  return fit;
}
export function routes(data,scaling,hosts,now){
  const result=[];
  for(const repo of scaling?.repositories||[])for(const p of repo.pools||[]){
    const pool=data.pools.find(x=>x.id===p.pool_id);
    const groups=(scaling.groups||[]).filter(g=>g.pools?.includes(p.pool_id));
    for(const id of pool?.hosts?.length?pool.hosts:[""]){
      const host=hosts.find(h=>h.id===id);
      const reasons=[];
      if(!data.admission_ready||data.guarded_inventory_hold||!data.experimental_provisioning_enabled) reasons.push("Check writer readiness");
      if(data.policy_revision!==scaling.policy_revision || [data.observed_at,scaling.observed_at,scaling.upstream_observed_at].some(t=>!(now-Date.parse(t)>=0&&now-Date.parse(t)<180000)))reasons.push("Refresh policy and inventory");
      if(!host?.observation_fresh||!host.last_observed_healthy||host.backend_binding_status!=="bound_observation")reasons.push("Verify host health");
      if(host?.new_claims_paused||host?.mode!=="enabled")reasons.push("Placement paused");
      if(p.upstream_state!=="observed"||!p.upstream_garm?.enabled)reasons.push("Verify native pool");
      if(!p.size_profile||!p.size_profile_resources)reasons.push("Verify profile");
      if(repo.charge_attribution==="incomplete"||scaling.unattributed_charged_runners>0)reasons.push("Reconcile attribution");
      if(!groups.length||groups.some(g=>!g.hosts?.includes(id)))reasons.push("Verify group membership");
      for(const item of [repo,p,...groups,scaling.global])if(item?.placement_hold||item?.over_limit_new_placements_stopped)reasons.push("Review placement hold");
      const size={...p.size_profile_resources,runners:1};
      const constraints=[["Fleet",scaling.global?.budget,scaling.global?.allocated],["Host",host?.budget,host?.allocated],
        ["Pool",p.ledger_budget,p.ledger_charged],...groups.map(g=>[g.name||g.id,g.limit,g.charged])];
      let fit=Math.min(...constraints.map(([name,limit,charged])=>capacity(name,limit,charged,size,reasons)));
      for(const [name,max,used] of [["Repository",repo.controller_max_runners,repo.live_allocated_runners],
        ["Pool",p.controller_max_runners,p.live_allocated_runners],["GARM",p.upstream_garm?.max_runners,p.live_allocated_runners]]){
        if(!count(max)||!count(used))reasons.push(name+" unknown");
        else {fit=Math.min(fit,max-used);if(max<=used)reasons.push(name+" cap");}
      }
      result.push({id,repo,p,groups,fit:reasons.length?null:fit,reasons:[...new Set(reasons)]});
    }
  }
  return result;
}

// The slope is a short-window warning only. No forecast across a gap,
// counter reset or sparse history. Hold out the final point for error.
export function forecast(series,ceiling,period){
  if(series.length<6||!(ceiling>0))return null;
  for(let i=0;i<series.length;i++){
    const [at,v]=series[i];
    if(!Number.isFinite(at)||!Number.isFinite(v)||v<0||v>ceiling)return null;
    if(i && (!(at>series[i-1][0])||at-series[i-1][0]>period||v<series[i-1][1]))return null;
  }
  const [start,base]=series[0], [stop,last]=series.at(-1), [end,train]=series.at(-2);
  const rate=(train-base)/(end-start);
  if(!(rate>0)||last<=train||stop-start<period)return null;
  const error=Math.abs(train+rate*(stop-end)-last);
  return {remaining:(ceiling-last)/rate,error};
}

const bounded=(x,min,max)=>Number.isSafeInteger(x)&&x>=min&&x<=max;
export function targetPools(policy,rule) {
  const g=policy.groups?.find(g=>g.id===rule.group&&!g.parent_id);
  if(!g)return [];
  return policy.repositories.flatMap(r=>rule.repository && rule.repository!==r.id?[]:
    r.pools.filter(p=>g.repositories.includes(r.id)||g.pools.includes(p.id)).map(p=>p.id));
}
export function validateTargets(policy) {
  const q=policy.queue_targets;
  if(q===undefined)return;
  if(q?.version!==1||typeof q.promote!=="boolean"||!Array.isArray(q.rules)||q.rules.length>128)throw Error("Invalid service target configuration.");
  const scopes=new Set(), pools=new Set();
  for(const r of q.rules){
    const key=JSON.stringify([r.group,r.repository||"",r.workflow||""]);
    const routes=targetPools(policy,r);
    if(!routes.length||scopes.has(key)||r.workflow&&(!r.repository||!/^[1-9][0-9]{0,18}$/.test(r.workflow)||BigInt(r.workflow)>9223372036854775807n))throw Error("Choose one target per scope, with a matching repository for workflow targets.");
    scopes.add(key);
    const boost=r.boost??0, after=r.boost_after_seconds??0;
    if(!bounded(r.p95_seconds,1,604800)||!bounded(r.max_seconds,r.p95_seconds,604800)||!bounded(boost,0,1000)||!bounded(after,0,r.max_seconds)||!!boost!==!!after||!bounded(r.priority,0,1000000-boost))throw Error("Check P95, maximum and boost limits. Supply both boost and trigger or neither.");
    if(!Array.isArray(r.reserved_pools??[])||(r.reserved_pools?.length??0)>128)throw Error("Choose at most 128 reserved pools per rule.");
    for(const p of r.reserved_pools??[]){
      if(!routes.includes(p)||pools.has(p))throw Error("Each reserved pool must match one rule and can be reserved only once.");
      pools.add(p);
    }
  }
}
export function targetRank(policy,group,repo,workflow,pool,age){
  const q=policy.queue_targets;
  const matches=q?.promote?q.rules.filter(t=>t.group===group&&(!t.repository||t.repository===repo)&&(!t.workflow||t.workflow===String(workflow))):[];
  const t=matches.find(t=>t.workflow)||matches.find(t=>t.repository)||matches[0];
  return {reserved:!!t?.reserved_pools?.includes(pool),service:t?t.priority+(t.boost&&age>=t.boost_after_seconds?t.boost:0):0};
}

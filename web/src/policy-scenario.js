import {targetRank} from "./queue-targets.js";
import {dimensions} from "./operations.js";

const byId=(list,id)=>list?.find(x=>x.id===id);
const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
export function differences(base,draft,current){
  const changes=[];
  function compare(path,b,d,c,fields){
    for(const field of fields)if(!equal(b?.[field],d?.[field])||!equal(b?.[field],c?.[field])){
      changes.push({path,field,before:b?.[field],after:d?.[field],current:c?.[field],canApply:!!(b&&c&&d)&&equal(b[field],c[field])&&!["hosts","pools","repositories","profile_limits","parent_id"].includes(field)&&!equal(b[field],d[field])});
    }
  }
  compare(["fleet"],base,draft,current,["placement","placement_model","queue_targets"]);
  for(const type of ["groups","repositories"]){
    for(const id of new Set([base,draft,current].flatMap(x=>x[type]?.map(r=>r.id)||[]))){
      const [b,d,c]=[base,draft,current].map(p=>byId(p[type],id));
      if(type==="groups"){
        compare([type,id],b,d,c,["name","parent_id","priority","weight","profile_limits","hosts","pools","repositories"]);
        compare([type,id,"limit"],b?.limit,d?.limit,c?.limit,dimensions);
      }else{
        compare([type,id],b,d,c,["priority","weight","max_runners"]);
        for(const pool of new Set([b,d,c].flatMap(r=>r?.pools.map(p=>p.id)||[]))){
          compare([type,id,pool],byId(b?.pools,pool),byId(d?.pools,pool),byId(c?.pools,pool),["max_runners","warm_idle","min_prepared"]);
        }
      }
    }
  }
  return changes;
}
export function reapply(policy,changes){
  const next=structuredClone(policy);
  for(const change of changes){
    const [type,id,part]=change.path;
    const parent=type==="fleet"?next:byId(next[type],id);
    const target=!part?parent:type==="groups"&&part==="limit"?parent?.limit:byId(parent?.pools,part);
    if(!target||!change.canApply||!equal(target[change.field],change.current))throw Error("Review removed or new resources separately.");
    if(change.after===undefined)delete target[change.field];
    else target[change.field]=change.after;
  }
  return next;
}

const plus=(a,b)=>Object.fromEntries(dimensions.map(k=>[k,(a?.[k]??0)+(b?.[k]??0)]));
const share=(a,b,w)=>Math.max(0,...dimensions.map(k=>b[k]>0?(a[k]||0)/b[k]:0))/(w||1);
const before=(a,b)=>Number(b.aged)-Number(a.aged)||(a.aged?b.age-a.age:0)||
  Number(b.reserved)-Number(a.reserved)||b.groupPriority-a.groupPriority||a.groupShare-b.groupShare||b.service-a.service||b.priority-a.priority||
  a.share-b.share||b.age-a.age||(a.repo===b.repo?b.native-a.native:0)||a.index-b.index;

// Fixed trace, one named pool and host per row. No invented alternatives.
// Holds other than recalculated caps and budgets remain binding.
export function replay(policy,observation,demand){
  const {global,hosts,repositories,groups=[]}=observation;
  const used=new Map(),limits=new Map(),result=[];
  const set=(key,limit,charge)=>{limits.set(key,limit);used.set(key,charge);};
  set("global",global.budget,global.allocated);
  for(const h of hosts)set("h"+h.id,h.budget,h.allocated);
  for(const g of policy.groups||[])set("g"+g.id,g.limit,byId(groups,g.id)?.charged);
  for(const r of repositories){
    let total={};
    for(const p of r.pools||[]){
      set("p"+p.pool_id,p.ledger_budget,p.ledger_charged);
      total=plus(total,p.ledger_charged);
    }
    set("r"+r.repository_id,{}, {...total,runners:r.live_allocated_runners});
  }
  const priorities=policy.queue_targets?.promote||[...policy.repositories,...policy.groups||[]].some(r=>r.priority);
  const weighted=policy.groups?.some(g=>g.weight);
  const pending=demand.map((item,index)=>({...item,index}));
  while(pending.length){
    const candidates=pending.map(item=>{
      const {pool,host,age}=item;
      const reasons=[...(item.holds||[])];
      const r=policy.repositories.find(r=>byId(r.pools,pool));
      const mapped=repositories.find(repo=>repo.repository_id===r?.id);
      const p=mapped?.pools?.find(p=>p.pool_id===pool);
      const profile=p?.size_profile;
      const size={...p?.size_profile_resources,runners:1};
      const membership=(policy.groups||[]).filter(g=>g.pools.includes(pool)||g.repositories.includes(r?.id));
      const outer=membership.find(g=>!g.parent_id);
      const currentGroups=groups.filter(g=>g.pools?.includes(pool));
      if(!outer || currentGroups.length!==membership.length ||
        currentGroups.some(g=>!membership.some(m=>m.id===g.id && (m.parent_id||"")===(g.parent_id||""))))
        reasons.push("Membership changed · refresh commissioned routes");
      const keys=["global","h"+host,"p"+pool,...membership.map(g=>"g"+g.id)];
      if(!r||!p||!profile||!p.upstream_garm?.enabled||p.upstream_state!=="observed")reasons.push("Missing or inactive pool");
      if(membership.some(g=>!g.hosts.includes(host))||!byId(hosts,host))reasons.push("Ineligible host");
      for(const g of membership){
        const original=byId(groups,g.id);
        if(!original||!original.pools.includes(pool))reasons.push("Membership needs review");
        if(Object.hasOwn(g.profile_limits||{},profile)){
          const ids=original?.pools||[];
          const matching=repositories.flatMap(r=>r.pools||[]).filter(x=>ids.includes(x.pool_id)&&x.size_profile===profile);
          if(matching.reduce((n,x)=>n+used.get("p"+x.pool_id).runners,0)>=g.profile_limits[profile])reasons.push("Profile cap");
        }
      }
      if(p&&r){
        if(used.get("r"+r.id).runners>=r.max_runners)reasons.push("Repository cap");
        if(used.get("p"+pool)?.runners>=Math.min(byId(r.pools,pool).max_runners,p.upstream_garm?.max_runners))reasons.push("Pool cap");
      }
      for(const k of keys)for(const dim of dimensions){
        const limit=limits.get(k)?.[dim],charge=used.get(k)?.[dim];
        if(dim==="disk_mib"&&limit===0)continue;
        if(!Number.isSafeInteger(charge)||!Number.isSafeInteger(limit)||!Number.isSafeInteger(size[dim])||size[dim]<=0)reasons.push("Incomplete resource evidence");
        else if(limit-charge<size[dim])reasons.push((k==="global"?"Fleet":k[0]==="g"?"Group":k[0]==="p"?"Pool":"Host")+" "+dim);
      }
      return {...item,...targetRank(policy,outer?.id,r?.id,item.workflow,pool,age),group:outer?.id,groupWeight:outer?.weight||0,dominant:share(used.get("r"+r?.id)||{},global.budget,1),reasons:[...new Set(reasons)],size,keys,repo:r?.id,aged:priorities&&age>=1800,groupPriority:outer?.priority||0,
        groupShare:weighted&&outer?share(used.get("g"+outer.id)||{},global.budget,outer.weight):0,
        priority:r?.priority||0,share:share(used.get("r"+r?.id)||{},global.budget,r?.weight),native:p?.upstream_garm?.priority||0};
    });
    const winner=candidates.filter(c=>!c.reasons.length).sort(before)[0];
    if(!winner){result.push(...candidates);break;}
    result.push({...winner,position:result.length+1});
    for(const key of [...winner.keys,"r"+winner.repo])used.set(key,plus(used.get(key),winner.size));
    pending.splice(pending.findIndex(p=>p.index===winner.index),1);
  }
  return result;
}

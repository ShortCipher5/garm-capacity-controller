import {grouped,percentile,time} from "./observation-review.js";

const minute=60000, week=7*24*60;
const weekday=t=>["Sun","Mon","Tue","Wed","Thu","Fri","Sat"][new Date(t).getUTCDay()];

// Forecast one minute ahead. Each training input must have been available
// at the origin, even when a producer later backfills an older measurement.
export function forecastReview(points,threshold=90){
  const bins=new Map();
  for(const p of points){
    const t=Math.floor(p.at/minute);
    if(!Number.isFinite(t))continue;
    const prior=bins.get(t);
    if(!prior || p.outage || (!prior.outage && p.at>=prior.at))bins.set(t,p);
  }
  const keys=[...bins.keys()].sort((a,b)=>a-b);
  const models=["Recent","Weekly"].map(name=>({name,n:0,error:0,alarms:0,misses:0,hits:0,lead:[],errors:[]}));
  const valid=p=>p&&!p.outage&&Number.isFinite(p.used)&&p.total>0&&p.used>=0;
  const pct=p=>100*p.used/p.total;
  let minutes=0,gaps=0,excluded=0,peak=-Infinity;
  for(let i=0;i<keys.length;i++){
    const t=keys[i], y=bins.get(t), x=bins.get(t-1);
    if(i)gaps+=t-keys[i-1]-1;
    if(!valid(y)){excluded++;continue;}
    peak=Math.max(peak,pct(y));
    if(!valid(x)||x.total!==y.total)continue;
    if(pct(x)>=threshold)minutes++;
    const origin=Math.max(x.seen,x.at);
    const known=k=>{
      const p=bins.get(k);
      return valid(p)&&p.total===x.total&&p.seen<=origin?p:null;
    };
    const prev=known(t-2),prior=[1,2,3].map(n=>[known(t-n*week-1),known(t-n*week)]);
    if(!prev||!known(t-1)||prior.flat().some(p=>!p)||y.at-x.at>90000||!(y.at>origin))continue;
    const values=[pct(x)+(pct(x)-pct(prev)),pct(x)+percentile(prior.map(([a,b])=>pct(b)-pct(a)),0.5)];
    for(const [index,m] of models.entries()){
      const guess=values[index],err=Math.abs(guess-pct(y));
      m.error+=err;m.errors.push(err);m.n++;
      if(pct(x)>=threshold)continue;
      if(guess>=threshold&&pct(y)<threshold)m.alarms++;
      if(guess<threshold&&pct(y)>=threshold)m.misses++;
      if(guess>=threshold&&pct(y)>=threshold){m.hits++;m.lead.push((y.at-origin)/1000);}
    }
  }
  return {minutes,gaps,excluded,peak,models:models.map(m=>({...m,mae:m.n?m.error/m.n:null,p95:percentile(m.errors),lead:percentile(m.lead,.5)}))};
}

export function pressureStreams(events){
  const rows=[];
  for(const e of events){
    if(e.confidence==="inferred")continue;
    function add(field,server,scope,total,used){
      if(server && total>0 && Number.isFinite(used))
        rows.push({key:JSON.stringify([e.synthetic,server,scope,field]),server,at:time(e),seen:Date.parse(e.observed_at),total,used});
    }
    for(const name of ["bytes","inodes"]){
      const total=e.sample?.["storage_total_"+name];
      add(name,e.server,[e.source,e.sample?.storage_scope,e.pool].filter(Boolean).join("/"),total,total-e.sample?.["storage_available_"+name]);
    }
    for(const c of e.decision?.candidates||[])
      add("slots",c.server,[e.source,c.pool,c.profile,e.decision.policy_revision].join("/"),c.capacity?.runners,c.reserved?.runners);
  }
  return grouped(rows,p=>p.key).map(([k,points])=>{
    const [synthetic,server,scope,field]=JSON.parse(k);
    const outages=events.filter(e=>e.kind==="outage"&&e.confidence!=="inferred"&&e.synthetic===synthetic&&(!e.server||e.server===server));
    return {name:[synthetic?"Synthetic":"Observed",server,scope,field].join(" · "),
      points:points.map(p=>({...p,outage:outages.some(e=>p.at>=time(e)&&(!e.until||p.at<Date.parse(e.until)))}))};
  });
}

export function exampleCycles(){
  return ["bytes","inodes","slots"].map((field,i)=>{
    const points=[];
    for(let w=0;w<9;w++){
      const burst=w===5;
      const values=i===0?[70,72,75,burst?98:91,92,82]:i===1?[80,80,80,burst?94:80,80,80]:[60,70,80,burst?82:90,95,75];
      values.forEach((used,j)=>{
        if(w===6 && j===2)return;
        const at=Date.UTC(2026,0,5+7*w,12,j);
        points.push({at,seen:at,used,total:100,outage:w===7&&j===3});
      });
    }
    return {name:"Synthetic · "+field,points};
  });
}

export function weekdayDemand(jobs){
  return grouped(jobs.filter(j=>!j.conflicts.length&&Number.isFinite(j.wait)),j=>
    JSON.stringify([j.rows[0].synthetic,weekday(j.at-j.wait*1000),j.group,j.profile,j.profile_revision]))
    .map(([key,list])=>[JSON.parse(key).map((x,i)=>i?x||"Unknown":x?"Synthetic":"Observed").join(" / "),list.length,percentile(list.map(j=>j.wait)),Math.max(...list.map(j=>j.wait))]);
}

import {model} from "./history-replay.js";

// Synthetic peak repeated daily over one week. Bytes are expressed in
// MiB here. The independent one-week study does not extrapolate invoices.
const hosts=[[4000,8192,16384,3],[2000,4096,8192,2]];
const proposed=[6000,12288,24576,4];
const sizes={S:[1000,2048,4096,1],M:[2000,4096,8192,1],H:[4000,8192,16384,1]};
const day=86400;

function week(){
  const trace=[];
  function add(d,repo,offset,profile,seconds,routes) {
    trace.push({jobID:trace.length+1,at:(d*day+offset)*1000,repo,group:"Shared",weight:1,
      profile,size:sizes[profile],runtime:seconds*1000,routes});
  }
  for(let d=0;d<7;d++){
    add(d,"A",0,"M",120,[0,1]);
    add(d,"B",0,"S",120,[0,1]);
    add(d,"A",1,"M",120,[0,1]);
    add(d,"B",2,"S",60,[0,1]);
    add(d,"C",3,"H",120,[0]);
    for(let i=0;i<8;i++)add(d,i%3?"A":"B",10+i*7,i%3?"M":"S",60,[0,1]);
  }
  return trace;
}
// Paired synthetic observations of A on M and S with identical durations.
// The largest CPU, memory and disk samples leave headroom on S.
export const matched=[
  {before:120,after:120,peak:[760,1720,3010]},
  {before:60,after:60,peak:[820,1630,3180]},
  {before:60,after:60,peak:[790,1750,3400]},
];
const alternatives=["Current","Equal","Prefer B","Resize A","Additional host"];
export function investment({delay,monthly,extra,budget,target,approved,coverage,resilient=true}){
  if(![delay,target].every(v=>Number.isSafeInteger(v)&&v>=0) || delay>365*day || target>day)return null;
  const trace=week();
  const matchedFit=matched.every(m=>m.before===m.after && m.peak.every((n,i)=>n<sizes.S[i]));
  const price=[monthly,extra,budget].every(v=>/^\d{1,8}(\.\d{1,2})?$/.test(v));
  function scenario(name,lost){
    const add=name==="Additional host";
    const stream=trace.map(j=>({...j,
      weight:name==="Prefer B" && j.repo==="B"?2:name!=="Equal" && name!=="Prefer B" && j.repo==="A"?2:1,
      size:name==="Resize A" && j.repo==="A"?sizes.S:j.size,extraRoute:approved}));
    const replay=model(stream,hosts[0],{machines:hosts,weighted:true,cap:5,groupCap:5,
      clone:add,delay:add?delay:0,addition:proposed,withdrawn:lost==null?[]:[lost]});
    const cost=price?Math.round(+monthly*100)+(add?Math.round(+extra*100):0):null;
    const finish=day*7*1000;
    const served=replay.placements.filter(p=>p.end<=finish);
    const inService=add&&approved&&delay<7*day;
    const capacities=hosts.map((h,i)=>i===lost?0:h[3]);
    const headroom=Math.min(5,capacities[0]+capacities[1]+(inService?proposed[3]:0));
    const repositories=replay.byRepo.map(({repo})=>{
      const completed=served.filter(p=>p.repo===repo);
      const waits=completed.map(p=>p.wait).sort((a,b)=>a-b);
      const total=stream.filter(j=>j.repo===repo).length;
      return {repo,served:completed.length,unmet:total-completed.length,
        median:waits[Math.ceil(waits.length*.5)-1],p95:waits[Math.ceil(waits.length*.95)-1],
        worst:waits.at(-1),useful:completed.reduce((n,p)=>n+p.runtime/1000,0)};
    });
    const usage=hosts.map((_,i)=>served.filter(p=>p.host===i).reduce((n,p)=>n+p.runtime/1000,0));
    const active=replay.placements.filter(p=>p.start<finish);
    const times=[0,...active.map(j=>j.start),...(inService?[delay*1000]:[])];
    const reserve=Math.min(...times.map(t=>{
      const online=capacities[0]+capacities[1]+(inService && t>=delay*1000?proposed[3]:0);
      return Math.min(5,online)-active.filter(j=>j.start<=t&&j.end>t).length;
    }));
    return {name,lost,cost,repositories,usage,headroom,heavy:repositories.find(r=>r.repo==="C").unmet,
      reserve,meets:repositories.every(r=>!r.unmet && r.worst<=target)};
  }
  const ordinary=alternatives.map(name=>scenario(name,null));
  const usage=ordinary[0].usage;
  const busiest=usage.indexOf(Math.max(...usage));
  const outage=alternatives.map(name=>scenario(name,busiest));
  const candidates=ordinary.filter((s,i)=>s.meets && (!resilient || outage[i].meets) && (s.name!=="Resize A" || matchedFit) && price && s.cost<=Math.round(+budget*100));
  const lowest=candidates.sort((a,b)=>a.cost-b.cost)[0];
  const recommendation=!coverage || !price?"Defer · verify sustained demand, matched size evidence, budget and prices":
    !lowest?"Defer · no affordable plan meets the selected waits":
    lowest.name==="Current"?"Keep current capacity":lowest.name==="Additional host"?
      "Review the additional host under G11. No spending authorized":"Review tuning · "+lowest.name;
  return {ordinary,outage,busiest,lowest,recommendation,usage};
}

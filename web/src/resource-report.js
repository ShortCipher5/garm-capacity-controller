import {ciUsageDiskView} from "./ci-health-usage.js";

export function cpuTime(job){
  const cpu=job.measured?.cpu;
  if(cpu?.average_millicpu===undefined||!cpu.covered_ns)return;
  return BigInt(cpu.average_millicpu)*BigInt(cpu.covered_ns)/1000n;
}
export function diskPeak(job){return ciUsageDiskView(job.measured?.disk).used?.peak;}

// A partial sample never consumes the entire bill by normalization.
// Divide by an operator-entered 30-day host supply, leaving a residual.
export function costReport(jobs,host,amount,supply,basis,asOf){
  if(!/^\d{1,8}(\.\d{1,2})?$/.test(amount)||!Number.isSafeInteger(supply)||supply<1||supply>1000000)return null;
  const cents=BigInt(Math.round(Number(amount)*100));
  const period=30*86400000;
  const capacity=BigInt(period)*1000000n*BigInt(supply);
  const totals=new Map();
  let unknown=0,elapsed=0n,successful=0;
  for(const j of jobs){
    if(j.server!==host||!j.execution_ns||j.assignment_conflict)continue;
    if(!(Date.parse(j.started_at)>=asOf-period&&Date.parse(j.completed_at)<=asOf)){unknown++;continue;}
    const consumption=basis==="slots"?BigInt(j.execution_ns):basis==="cpu"?cpuTime(j):
      j.allocated_millicpu?BigInt(j.allocated_millicpu)*BigInt(j.execution_ns)/1000n:undefined;
    if(consumption===undefined){unknown++;continue;}
    const key=[j.source,j.repository_id,j.workflow_id,j.conclusion||"outcome unknown"].join(" / ");
    totals.set(key,(totals.get(key)??0n)+consumption);
    elapsed+=consumption;
    if(j.conclusion==="success")successful++;
  }
  if(elapsed>capacity)return {exceeded:true};
  const rows=Array.from(totals,([key,n])=>({key,cents:n*cents/capacity}));
  const residual=cents-rows.reduce((n,row)=>n+row.cents,0n);
  const repositories=new Map();
  for(const item of rows){
    const name=item.key.split(" / ",2).join(" / ");
    repositories.set(name,(repositories.get(name)||0n)+item.cents);
  }
  return {rows,repositories:[...repositories],residual,unknown,successful,cents,elapsed};
}

export function timeBuckets(jobs){
  const buckets=new Map();
  for(const job of jobs){
    const t=Date.parse(job.completed_at||job.observed_at||job.assignment_observed_at);
    if(!Number.isFinite(t))continue;
    const hour=new Date(t).toISOString().slice(0,13).replace("T"," ");
    const row=buckets.get(hour)||{hour,jobs:0,waits:[],profiles:new Set()};
    row.jobs++;row.profiles.add(job.profile||"unknown");
    if(job.queue?.basis==="observed_endpoints")row.waits.push(BigInt(job.queue.nanoseconds));
    buckets.set(hour,row);
  }
  return [...buckets.values()].sort((a,b)=>a.hour.localeCompare(b.hour));
}

// Fixed cohort sensitivity analysis. Reconstruct arrivals only from exact
// endpoints, and leave the actual broker's placement authority untouched.
export function arrivalTrace(jobs,host,profile){
  return jobs.filter(j=>j.server===host&&j.profile===profile&&!j.assignment_conflict&&
    j.queue?.basis==="observed_endpoints"&&j.execution_ns&&Date.parse(j.completed_at)>Date.parse(j.started_at))
    .map(j=>({at:Date.parse(j.started_at)-Number(j.queue.nanoseconds)/1e6,
      runtime:Number(j.execution_ns)/1e6,repo:j.source+"/"+j.repository_id,workflow:j.workflow_id}))
    .sort((a,b)=>a.at-b.at);
}
export function simulate(trace,slots,priority="",faster=""){
  if(!Number.isInteger(slots)||slots<1||slots>10000||trace.length>500||!trace.length)return [];
  const pending=trace.slice(),free=Array(slots).fill(-Infinity),waits=new Map();
  while(pending.length){
    const earliest=Math.min(...free),now=Math.max(earliest,pending[0].at);
    // Never defer a fitting aged request for a new high-priority job.
    const preferred=now-pending[0].at>=1800000?-1:pending.findIndex(j=>j.repo===priority&&j.at<=now);
    const [j]=pending.splice(Math.max(0,preferred),1);
    free[free.indexOf(earliest)]=now+j.runtime*(faster===j.repo+"/"+j.workflow?.toString()?0.8:1);
    if(!waits.has(j.repo))waits.set(j.repo,[]);
    waits.get(j.repo).push((now-j.at)/1000);
  }
  return [...waits].sort(([a],[b])=>a.localeCompare(b)).map(([repo,w])=>{
    w.sort((a,b)=>a-b);
    return {repo,count:w.length,median:w[Math.ceil(w.length/2)-1],tail:w[Math.ceil(w.length*.95)-1],max:w.at(-1)};
  });
}

// Compare the same UTC hour across four complete prior weeks. Empty
// intervals are censored. Never turn a missing observation into zero load.
export function recurring(jobs,start,slots,asOf,heavyProfile=""){
  const hour=3600000,week=168*hour;
  if(!Number.isSafeInteger(start)||start%hour||!Number.isSafeInteger(asOf)||
    start<asOf||start+3*hour>asOf+week||!Number.isSafeInteger(slots)||slots<0||slots>10000)return [];
  const trace=jobs.filter(j=>!j.assignment_conflict&&j.server&&j.profile&&j.execution_ns&&Date.parse(j.started_at)<Date.parse(j.completed_at));
  return [0,1,2].map(offset=>{
    const at=start+offset*hour;
    const history=[4,3,2,1].map(n=>{
      const left=at-n*week,right=left+hour;
      const events=[],repos=new Set(),profiles=new Set(),waits=[];
      let heavyJobs=0,heavyMillis=0;
      for(const j of trace){
        const a=Date.parse(j.started_at),b=Date.parse(j.completed_at);
        if(a>=right||b<=left)continue;
        if(j.profile===heavyProfile){
          heavyJobs++;
          heavyMillis+=Math.min(right,b)-Math.max(left,a);
        }
        events.push([Math.max(left,a),1],[Math.min(right,b),-1]);
        repos.add(j.source+"/"+j.repository_id);profiles.add(j.profile);
        if(j.queue?.basis==="observed_endpoints"&&a>=left)waits.push(Number(j.queue.nanoseconds)/1e9);
      }
      events.sort(([a,x],[b,y])=>a-b||x-y);
      let count=0,peak=0,over=0,last=left;
      for(const [time,change] of events){
        if(count>slots)over+=time-last;
        last=time;count+=change;peak=Math.max(peak,count);
      }
      const classified=heavyProfile!==""&&peak>0;
      return {heavyJobs:classified?heavyJobs:null,heavySlotSeconds:classified?heavyMillis/1000:null,
        at:new Date(left).toISOString(),peak:peak||null,overSeconds:peak?over/1000:null,
        repositories:[...repos],profiles:[...profiles],waitSamples:waits.length,worstWait:waits.length?Math.max(...waits):null};
    });
    const recent=history[3].peak;
    const prior=history.slice(0,3).map(w=>w.peak).sort((a,b)=>a-b);
    const estimate=history.every(w=>w.peak)?prior[1]:null;
    return {utc:new Date(at).toISOString(),history,coveredWeeks:history.filter(h=>h.peak!==null).length,estimate,error:estimate===null?null:recent-estimate};
  });
}

// Input is a reviewed partition of NON-execution occupancy for exactly
// the same host and period. A blank is missing evidence, not zero.
export function overheadCosts(cost,supply,values){
 if(!cost||cost.exceeded||!Number.isSafeInteger(supply)||supply<=0)return null
 const capacity=BigInt(supply)*30n*24n*3600n*1000000000n
 let units=0n,remaining=cost.residual
 const rows=[]
 for(const [name,value] of Object.entries(values)){
   if(value==="")continue
   if(!/^\d{1,10}(\.\d{1,3})?$/.test(value))return null
   const ns=BigInt(Math.round(Number(value)*1000))*3600000000n
   const cents=ns*cost.cents/capacity
   units+=ns
   remaining-=cents
   rows.push({name,hours:value,cents:String(cents)})
 }
 return units+cost.elapsed>capacity||remaining<0n?null:{rows,remaining:String(remaining)}
}

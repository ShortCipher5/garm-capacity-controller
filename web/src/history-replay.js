// Closed historical trace, one original host and optionally one compatible
// clone. Durations are held fixed. No fetch, policy write or grant code.
export const axes=["cpu_millis","ram_mib","disk_mib","runners"];
const labels=["CPU","RAM","Disk","Slots"];
const valid=n=>Number.isSafeInteger(n)&&n>=0;
export const repository=j=>j.source+"/"+j.repository_id;
export const sizeKey=j=>[j.profile,j.revision,j.allocated_millicpu,j.allocated_ram_mib,j.allocated_disk_mib].join("/");
export function historyTrace(jobs,host,lower=false){
  const trace=[];
  for(const j of jobs){
    const start=Date.parse(j.started_at),end=Date.parse(j.completed_at);
    const size=[Number(j.allocated_millicpu),Number(j.allocated_ram_mib),Number(j.allocated_disk_mib),1];
    const exact=j.queue?.basis==="observed_endpoints";
    if(j.server!==host||j.assignment_conflict||!j.profile||!j.revision||!(end>start)||!j.execution_ns||
      !size.every(n=>valid(n)&&n>0)||!j.queue||(!exact&&!lower))continue;
    const at=start-Number(j.queue.nanoseconds)/1e6;
    if(!Number.isFinite(at)||at>start)continue;
    trace.push({at,runtime:Number(j.execution_ns)/1e6,repo:repository(j),profile:sizeKey(j),size,job:j,exact});
  }
  return trace.sort((a,b)=>a.at-b.at);
}

export function model(trace,budget,options){
  const {clone=false,priority="",cap,resize,standby,cold=0,ready=0,groupCap}=options;
  if(!trace.length||trace.length>128||budget.length!==4||!budget.every(valid)||
    ![cap,groupCap,cold,ready].every(valid)||cold>86400||ready>86400||
    resize&&!resize.size.every(n=>valid(n)&&n>0))return null;
  const pending=trace.map(j=>({...j,size:resize?.profile===j.profile?resize.size:j.size}));
  const active=[],finished=[],unserved=[],blocks=new Set();
  const reserved=standby&&pending.find(j=>j.profile===standby.profile&&j.repo===standby.repo);
  if(standby&&(!reserved||reserved.size.some((n,i)=>n>budget[i])||!groupCap||standby.repo===priority&&!cap))return null;
  const supply=clone?2:1;
  let now=pending[0].at,busy=0;
  while(pending.length){
    for(let i=active.length-1;i>=0;i--)if(active[i].end<=now)active.splice(i,1);
    const candidates=pending.filter(j=>j.at<=now);
    // Stable arrival order for fitting aged requests.
    const rank=j=>now-j.at>=1800000?2:j.repo===priority?1:0;
    candidates.sort((a,b)=>rank(b)-rank(a));
    let started=false;
    for(const j of candidates){
      const spare=reserved&&j.profile===reserved.profile&&j.repo===reserved.repo;
      const availableSpare=!!reserved&&!active.some(a=>a.warm);
      const inUse=active.filter(a=>a.repo===j.repo).length;
      if(j.repo===priority&&inUse+Number(availableSpare&&j.repo===reserved.repo&&!spare)>=cap){blocks.add("Repository");continue;}
      if(active.length+Number(availableSpare&&!spare)>=groupCap){blocks.add("Shared ceiling");continue;}
      for(let host=0;host<supply;host++){
        const local=active.filter(a=>a.host===host);
        const useSpare=host===0&&spare&&!local.some(a=>a.warm);
        const hold=host===0&&reserved&&!local.some(a=>a.warm)&&!useSpare;
        const binding=j.size.findIndex((n,i)=>n+local.reduce((v,a)=>v+a.size[i],0)+(hold?reserved.size[i]:0)>budget[i]);
        if(binding>=0){blocks.add(labels[binding]);continue;}
        const end=now+j.runtime+1000*(useSpare?ready:cold);
        const row={...j,host,end,warm:!!useSpare,wait:(end-j.runtime-j.at)/1000};
        active.push(row);finished.push(row);pending.splice(pending.indexOf(j),1);
        busy+=j.runtime;started=true;break;
      }
    }
    if(started)continue;
    const next=Math.min(...active.map(a=>a.end),...pending.filter(j=>j.at>now).map(j=>j.at));
    if(!Number.isFinite(next)){unserved.push(...pending);break;}
    now=next;
  }
  const span=Math.max(...finished.map(j=>j.end))-trace[0].at;
  const byRepo=[...new Set(trace.map(j=>j.repo))].map(repo=>{
    const waits=finished.filter(j=>j.repo===repo).map(j=>j.wait).sort((a,b)=>a-b);
    return {repo,count:waits.length,median:waits[Math.ceil(waits.length*.5)-1],tail:waits[Math.ceil(waits.length*.95)-1],
      worst:waits.at(-1),unserved:unserved.filter(j=>j.repo===repo).length};
  });
  return {byRepo,blocks:[...blocks],completed:finished.length,unserved:unserved.length,warm:finished.filter(j=>j.warm).length,
    utilization:span>0&&budget[3]?busy/(span*supply*budget[3]):null};
}

// Screen the later period separately. A fitting sample never proves a
// smaller machine safe, even when the counters cover the entire window.
export function screen(trace,profile,size,peak){
  const jobs=trace.filter(j=>j.profile===profile).sort((a,b)=>Date.parse(a.job.started_at)-Date.parse(b.job.started_at));
  const split=Math.floor(jobs.length*.7);
  return [jobs.slice(0,split),jobs.slice(split)].map(rows=>{
    let unknown=0,risk=0;
    for(const {job:j} of rows){
      const m=j.measured,disk=peak(j);
      if(j.conclusion!=="success"||Number(m?.cpu?.peak_interval_millicpu)>=size[0]||
        Number(m?.ram?.sample_peak_bytes)>=size[1]*1048576||Number(disk)>=size[2]*1048576)risk++;
      else if(!m?.cpu?.complete||!m?.ram?.complete||!m.ram.sample_peak_bytes||disk===undefined)unknown++;
    }
    return {total:rows.length,risk,unknown};
  });
}

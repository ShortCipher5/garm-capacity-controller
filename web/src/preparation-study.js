import {grouped,time,percentile} from "./observation-review.js";

// Count one provider job once. Only full closed intervals can establish
// resource time. Split standby at UTC boundaries, including across midnight.
export function preparationHours(events,jobs,asOf) {
  const hour=3600000, end=Math.floor(asOf/hour)*hour, start=end-24*hour;
  const rows=Array.from({length:24},(_,i)=>({at:start+i*hour,rows:new Map(),missing:false}));
  function item(row,repo,profile,kind,host,revision) {
    profile=[host||"?",profile||"?",revision||"?"].join(" / ");
    const key=JSON.stringify([repo,profile,kind]);
    if(!row.rows.has(key))row.rows.set(key,{repo,profile,kind,count:0,hits:0,misses:0,
      abandoned:0,cold:[],seconds:0,usage:[0,0,0],incomplete:!host || !revision});
    return row.rows.get(key);
  }
  for(const j of jobs) {
    const queue=j.rows.filter(e=>e.kind==="queued" && e.confidence!=="inferred");
    const at=queue.length===1?time(queue[0]):j.at;
    if(at<start || at>=end)continue;
    const entry=item(rows[Math.floor((at-start)/hour)],j.repository,j.profile,"Demand",j.server,j.profile_revision);
    entry.count++;
    if(j.conflicts.length || queue.length!==1 || !j.profile || !j.server || !j.profile_revision){entry.incomplete=true;continue;}
    if(j.strategy==="Prepared hit")entry.hits++;
    else if(j.strategy==="Prepared miss")entry.misses++;
    else if(j.strategy==="Creation observed" && Number.isFinite(j.startup))entry.cold.push(j.startup);
    else entry.incomplete=true;
  }
  const facts=events.filter(e=>e.confidence!=="inferred");
  const intervals=facts.filter(e=>["prepared","idle"].includes(e.kind));
  const lane=e=>JSON.stringify([e.synthetic,e.server,e.pool]);
  const conflicts=new Set();
  for(const [,list] of grouped(intervals,e=>e.kind==="prepared"?lane(e):JSON.stringify([e.synthetic,e.server,e.request_id,"idle"]))){
    const sorted=list.sort((a,b)=>time(a)-time(b));
    for(let i=0;i<sorted.length;i++)for(let k=i+1;k<sorted.length;k++){
      if(sorted[i].until && time(sorted[k])>=Date.parse(sorted[i].until))break;
      conflicts.add(sorted[i]);conflicts.add(sorted[k]);
    }
  }
  for(const e of intervals){
    const a=time(e), b=e.until?Date.parse(e.until):Infinity;
    if(a>=end || b<=start)continue;
    const related=facts.filter(f=>f.request_id===e.request_id && f.server===e.server &&
      f.pool===e.pool && f.repository===e.repository && f.synthetic===e.synthetic);
    const receipts=related.filter(f=>f.kind==="reserved" && time(f)<=a);
    const size=e.resources || (receipts.length===1?receipts[0].resources:null);
    const abandoned=e.kind==="prepared" && related.some(f=>f.kind==="preparation_returned" && time(f)===b);
    for(const row of rows){
      const seconds=(Math.min(row.at+hour,b)-Math.max(row.at,a))/1000;
      if(seconds<=0)continue;
      const entry=item(row,e.repository,e.profile,e.kind==="idle"?"Stock idle":"Guarded preparation",e.server,e.profile_revision);
      const dims=[size?.cpu_millis,size?.memory_bytes,size?.disk_bytes];
      if(conflicts.has(e) || !e.server || !e.pool || !e.request_id || !Number.isFinite(b) ||
        !dims.every(n=>Number.isSafeInteger(n) && n>0) || size?.runners!==1) {
        entry.incomplete=true;continue;
      }
      entry.seconds+=seconds;
      if(abandoned && b>row.at && b<=row.at+hour)entry.abandoned++;
      dims.forEach((n,i)=>entry.usage[i]+=seconds*n/(3600*(i?2**30:1000)));
    }
  }
  for(const row of rows){
    row.missing=facts.some(e=>e.kind==="outage" && time(e)<row.at+hour && (!e.until || Date.parse(e.until)>row.at));
    for(const r of row.rows.values())r.median=percentile(r.cold,0.5);
  }
  return rows;
}

// One interchangeable shared slot, one approved preparation lane, no
// registration. Cycles are disjoint, so no startup is credited twice.
export function preparationExample(busy,enabled,cold,price) {
  if(!Number.isInteger(cold) || cold<0 || cold>60 || !Number.isFinite(price) || price<0 || price>100)return null;
  const events=[];
  let displaced=0, hits=0, charged=0, abandoned=0;
  for(const offset of busy?[0,120,240]:[0]){
    const until=busy?10:90;
    const original=busy?10:100;
    const hit=enabled && busy;
    const bStart=enabled?(hit?until+10:until):2;
    // B runs for five seconds. Without preparation it finishes before A.
    const aStart=original+(hit?0:cold);
    events.push({offset,original:offset+original,aStart:offset+aStart,bStart:offset+bStart,
      outcome:hit?"Prepared hit":enabled?"Returned unused · miss":"Cold"});
    displaced+=bStart-2;
    if(hit)hits++;
    if(enabled){charged+=until;if(!hit)abandoned++;}
  }
  const threshold=hits?(displaced+charged*price)/hits:null;
  return {events,hits,misses:enabled?events.length-hits:0,charged,abandoned,displaced,
    saved:hits*cold,threshold,net:hits*cold-displaced-charged*price};
}

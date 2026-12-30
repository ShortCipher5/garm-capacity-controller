// Opt-in, read-only operator monitor. The SQLite file is private to this
// process and CLI. It never opens the admission database or sends messages.
import {DatabaseSync} from "node:sqlite";
import {readFileSync,statSync,writeFileSync,renameSync} from "node:fs";
import {join} from "node:path";
import {get} from "node:https";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {setTimeout as delay} from "node:timers/promises";
import {validateOverview} from "../web/src/client.js";
import {runnerDiskHealthRows} from "../web/src/runner-disk-health.js";
import {validateFleetHistory} from "../web/src/fleet-observation-client.js";
import {ciHealthFresh,validateCIHealthSnapshot} from "../web/src/ci-health-client.js";
import {readings} from "../web/src/operations.js";

export const defaults={pressure:90,queueMinutes:30,staleSeconds:180,heldSlots:1,failedSlots:2,failureMinutes:30,failedOperations:2,retiringMinutes:15};
export function rules(input={}){
  const r={...defaults,...input};
  for(const [key,n] of Object.entries(r))if(!Object.hasOwn(defaults,key)||!Number.isSafeInteger(n)||n<1||n>(key==="pressure"?100:86400))throw Error("Invalid threshold");
  return r;
}
export function evaluate(data,timing,metrics,config,now){
  const facts=[];
  const check=(scope,rule,value,severity,action)=>facts.push({scope,rule,value,severity,action});
  const fresh=t=>now-Date.parse(t)>=0 && now-Date.parse(t)<=config.staleSeconds*1000;
  const valid=data?.mode==="experimental-ledger"&&fresh(data.observed_at);
  check("fleet","monitor",!valid,"critical","Check read access, clock and overview freshness");
  if(!valid)return facts;
  const busy=r=>["cpu_millis","ram_mib","runners","disk_mib"].some(k=>r.budget[k]>0&&r.allocated[k]>=r.budget[k]);
  check("fleet","capacity",busy(data.global),"warning","Inspect the binding budget and held reservations");
  check("fleet","failed charges",Number.isSafeInteger(data.states.failed)?data.states.failed>=config.failedSlots:null,"critical","Review failed originals and provider receipts");
  const jobs=timing?.timing?.attempts.flatMap(a=>a.jobs).filter(j=>j.status==="queued");
  check("fleet","queue source",data.ci_health_available?!jobs:null,"warning","Check timing source and freshness");
  // An observed subset cannot establish recovery of other waiting jobs.
  if(jobs){
    for(const a of timing.timing.attempts)for(const j of a.jobs){
      const scope="job/"+[a.source,a.repository_id,a.workflow_id,a.run_id,a.attempt,j.id].join("/");
      const late=j.waiting&&BigInt(j.waiting.nanoseconds)>=BigInt(config.queueMinutes)*60000000000n;
      if(j.status==="queued"&&!late)continue;
      check(scope,"queue delay",j.status==="queued"?true:j.status==="unknown"?null:false,"warning","Check workflow eligibility, queue decision and limits");
    }
  }
  for(const h of data.hosts){
    const scope="host/"+encodeURIComponent(h.id);
    const ok=h.observation_fresh&&fresh(h.observed_at)&&h.backend_binding_status==="bound_observation"&&
      (!h.observation_valid_until||Date.parse(h.observation_valid_until)>now);
    check(scope,"observation",!ok,"critical","Check the enrolled connection and monitor");
    check(scope,"unhealthy",ok?!h.last_observed_healthy:null,"critical","Inspect host health before placement");
    check(scope,"capacity",busy(h),"warning","Inspect reserves and charged routes");
    for(const [key,n] of [["held",config.heldSlots],["retiring",1]]){
      const value=h.runner_states?.[key];
      check(scope,key,Number.isSafeInteger(value)&&value>=0?value>=n:null,"warning","Check original operation and signed retirement");
    }
    const sample=metrics.get(h.id);
    const values=Number.isSafeInteger(sample?.observed_unix_ms)&&now-sample.observed_unix_ms<=config.staleSeconds*1000?
      readings(sample,now):[];
    check(scope,"OS feed",!values.some(Number.isFinite),"warning","Check signed server observations");
    for(const [i,key] of ["CPU","memory","root disk"].entries())check(scope,key,Number.isFinite(values[i])?values[i]>=config.pressure:null,"warning","Compare measured pressure with reservations");
    const disks=runnerDiskHealthRows(h.runner_disk_health,now);
    const currentDisk=d=>d.state==="current"&&now-d.observed<=config.staleSeconds*1000;
    check(scope,"storage feed",!disks.length||disks.some(d=>!currentDisk(d)),"warning","Verify runner storage monitor");
    for(const d of disks)for(const unit of ["Bytes","Inodes"]){
      const low=currentDisk(d)?d["available"+unit]*100n<=d["total"+unit]*BigInt(100-config.pressure):null;
      check(scope+"/"+d.pool,unit,low,"critical","Inspect filesystem floor and retained originals. Do not reclaim automatically");
    }
  }
  return facts;
}

export function journal(file){
  const db=new DatabaseSync(file);
  db.exec(`PRAGMA busy_timeout=3000;
    CREATE TABLE IF NOT EXISTS incident(id INTEGER PRIMARY KEY,scope TEXT,rule TEXT,severity TEXT,action TEXT,version TEXT,opened INTEGER,seen INTEGER,closed INTEGER,prior INTEGER,ack TEXT,mute INTEGER);
    CREATE UNIQUE INDEX IF NOT EXISTS active_rule ON incident(scope,rule) WHERE closed IS NULL;
    CREATE TABLE IF NOT EXISTS transition(id INTEGER,at INTEGER,kind TEXT,version TEXT,notify INTEGER);
    CREATE TABLE IF NOT EXISTS journal_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),site TEXT NOT NULL);
    INSERT OR IGNORE INTO journal_identity VALUES(1,lower(hex(randomblob(8))));
    CREATE TABLE IF NOT EXISTS health(singleton INTEGER PRIMARY KEY CHECK(singleton=1), evaluated INTEGER, success INTEGER, last_sequence INTEGER, gap INTEGER);
    INSERT OR IGNORE INTO health VALUES(1,NULL,NULL,NULL,NULL);
    CREATE TABLE IF NOT EXISTS outcome(sequence INTEGER PRIMARY KEY,at INTEGER NOT NULL,identity TEXT UNIQUE NOT NULL,result TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sample(scope TEXT,rule TEXT,since INTEGER,seen INTEGER,version TEXT,PRIMARY KEY(scope,rule));`);
  function transaction(fn){
    db.exec("BEGIN IMMEDIATE");
    try{fn();db.exec("COMMIT");}catch(e){db.exec("ROLLBACK");throw e;}
  }
  function event(id,at,kind,version,notify){
    db.prepare("INSERT INTO transition VALUES(?,?,?,?,?)").run(id,at,kind,version,+notify);
  }
  return {
    site:db.prepare("SELECT site FROM journal_identity").get().site,
    close:()=>db.close(),
    record(facts,config,now,overview=null){
      const version=createHash("sha256").update("rules-1"+JSON.stringify(config)).digest("hex").slice(0,16);
      transaction(()=>{
        const status=db.prepare("SELECT * FROM health").get();
        if(status.evaluated!==null&&now<=status.evaluated)return;
        const success=overview&&facts.some(f=>f.scope==="fleet"&&f.rule==="monitor"&&f.value===false);
        const extra=[];
        let sequence=status.last_sequence,gap=status.gap;
        if(success){
          const events=[...overview.events].sort((a,b)=>a.sequence-b.sequence);
          let incomplete=!events.length||events.at(-1).sequence<sequence;
          for(const e of events){
            if(!Number.isSafeInteger(e.sequence)||e.sequence<1||!(Date.parse(e.at)<=now)){incomplete=true;continue;}
            if(e.sequence<=sequence)continue;
            if(sequence!==null&&e.sequence!==sequence+1)incomplete=true;
            sequence=e.sequence;
            if(e.kind!=="native_operation_recorded")continue;
            const match=/^([a-f0-9]{64}):(failed|succeeded)$/.exec(e.request_key);
            if(!match)continue;
            const hash=createHash("sha256").update(match[1]).digest("hex");
            db.prepare("INSERT OR IGNORE INTO outcome VALUES(?,?,?,?)").run(sequence,Date.parse(e.at),hash,match[2]);
          }
          if(incomplete)gap=now;
          const since=now-config.failureMinutes*60000;
          const failed=db.prepare("SELECT count(*) n FROM outcome WHERE at>? AND result='failed'").get(since).n;
          extra.push({scope:"fleet",rule:"audit coverage",value:incomplete,severity:"warning",action:"Inspect audit continuity and the last complete collection"});
          extra.push({scope:"fleet",rule:"repeated provisioning failures",value:failed>=config.failedOperations?true:
            incomplete||gap!==null&&gap>since?null:false,severity:"critical",action:"Inspect distinct native create and start receipts in the rolling window"});
        }
        db.prepare("UPDATE health SET evaluated=?,success=?,last_sequence=?,gap=?").run(now,success?Date.parse(overview.observed_at):status.success,sequence,gap);
        const previous=db.prepare("SELECT seen FROM sample WHERE scope='fleet' AND rule='collection gap'").get();
        const interruption={scope:"fleet",rule:"collection gap",value:!!previous&&now-previous.seen>180000,
          severity:"warning",action:"Check monitor uptime and missing observations before relying on trends"};
        for(const {scope,rule,value,severity,action} of [...facts,...extra,interruption]){
          if(typeof value!=="boolean")continue;
          const prior=db.prepare("SELECT * FROM incident WHERE scope=? AND rule=? ORDER BY id DESC LIMIT 1").get(scope,rule);
          const sample=db.prepare("SELECT * FROM sample WHERE scope=? AND rule=?").get(scope,rule);
          if(sample&&sample.seen>=now)continue;
          const since=value&&sample?.version===version&&now-sample.seen<=180000?sample.since??now:value?now:null;
          db.prepare("INSERT OR REPLACE INTO sample VALUES(?,?,?,?,?)").run(scope,rule,since,now,version);
          if(value&&(!prior||prior.closed)){
            if(rule==="retiring"&&now-since<config.retiringMinutes*60000)continue;
            const id=db.prepare("INSERT INTO incident(scope,rule,severity,action,version,opened,seen,prior) VALUES(?,?,?,?,?,?,?,?)")
              .run(scope,rule,severity,action,version,now,now,prior?.id??null).lastInsertRowid;
            event(id,now,"opened",version,true);
          }else if(prior&&!prior.closed){
            db.prepare("UPDATE incident SET seen=?,closed=? WHERE id=?").run(now,value?null:now,prior.id);
            if(!value)event(prior.id,now,"recovered",version,!(prior.mute>now));
          }
        }
      });
    },
    respond(id,operator,minutes,now,expected=null){
      if(typeof operator!=="string"||!/^[a-zA-Z0-9_-]{1,40}$/.test(operator)||!Number.isSafeInteger(minutes)||minutes<0||minutes>1440)throw Error("Check operator alias and mute duration");
      transaction(()=>{
        const row=db.prepare("SELECT * FROM incident WHERE id=? AND closed IS NULL").get(id);
        if(!row||expected&&(expected.opened!==row.opened||expected.version!==row.version||expected.scope!==row.scope||expected.rule!==row.rule||expected.ack!==row.ack||expected.mute!==row.mute))throw Error("Check the original incident");
        db.prepare("UPDATE incident SET ack=?,mute=? WHERE id=?").run(operator,minutes?now+60000*minutes:null,id);
        event(id,now,minutes?"muted":"acknowledged",row.version,false);
      });
    },
    report:()=>({generated:Date.now(),health:db.prepare("SELECT evaluated,success,gap FROM health").get(),
      operations:db.prepare("SELECT sequence,at,result FROM outcome ORDER BY sequence DESC LIMIT 100").all(),incidents:db.prepare("SELECT * FROM incident WHERE closed IS NULL OR id IN (SELECT id FROM incident ORDER BY id DESC LIMIT 100) ORDER BY scope,opened DESC").all(),
      transitions:db.prepare("SELECT * FROM transition ORDER BY rowid DESC LIMIT 200").all()})
  };
}

function privateFile(path){
  const s=statSync(path);
  if(!s.isFile()||s.uid!==process.getuid()||(s.mode&0o077))throw Error("Expected an owner-only file");
  return readFileSync(path,"utf8");
}
class WriterMonitorActive extends Error {}
export function checkEvaluator(data,header){
  if(data?.incidents || header==="writer")throw new WriterMonitorActive("Use the active writer incident journal");
}
async function collect(config){
  const url=new URL(config.origin);
  if(url.protocol!=="https:"||url.origin!==config.origin||!["localhost","127.0.0.1","[::1]"].includes(url.hostname))throw Error("Use a dedicated loopback TLS origin");
  const token=privateFile(config.readFile).trim();
  if(!/^[0-9a-f]{64}$/.test(token))throw Error("Invalid read credential");
  const ca=privateFile(config.caFile);
  const request=path=>new Promise((resolve,reject)=>{
    const req=get(url.origin+"/admin/api/v1/"+path,{ca,rejectUnauthorized:true,signal:AbortSignal.timeout(8000),
      headers:{Authorization:"Bearer "+token,Accept:"application/json"}},r=>{
      if(r.statusCode!==200){r.resume();reject();return;}
      const chunks=[];let length=0;
      r.on("error",reject).on("data",b=>{length+=b.length;if(length>4194304)r.destroy(Error("Oversize"));else chunks.push(b);});
      r.on("end",()=>{try{const body=JSON.parse(Buffer.concat(chunks).toString());if(path==="overview")checkEvaluator(body,r.headers["x-garm-incident-evaluator"]);resolve(body);}catch(error){reject(error);}});
    });
    req.on("error",reject);
  });
  const data=validateOverview(await request("overview"));
  const metrics=new Map();
  let timing;
  if(data.ci_health_available)try{
    const t=validateCIHealthSnapshot(await request("ci-health"));
    if(ciHealthFresh(t,Date.now()))timing=t;
  }catch{}
  const pending=[...(data.hosts||[])];
  await Promise.all(Array.from({length:4},async()=>{
    while(pending.length){
      const host=pending.shift().id;
      if([".",".."].includes(host))continue;
      try{metrics.set(host,validateFleetHistory(await request("server-observations/"+encodeURIComponent(host)+"?limit=1")).at(-1)?.os);}catch{}
    }
  }));
  return {data,timing:ciHealthFresh(timing,Date.now())?timing:null,metrics};
}
function publish(path,value){
  const tmp=path+"."+process.pid+".tmp";
  writeFileSync(tmp,JSON.stringify(value),{flag:"wx",mode:0o600});
  renameSync(tmp,path);
}
async function main([mode,file,id,operator,minutes="0"]){
  process.umask(0o077);
  const config=JSON.parse(privateFile(file));
  const thresholds=rules(config.thresholds);
  if(!["watch","once","preview","report","ack","respond","rehearse","health"].includes(mode))throw Error("Unknown command");
  const site=createHash("sha256").update(config.origin).digest("hex").slice(0,16);
  const base=config.stateDirectory?join(config.stateDirectory,"fleet"):file;
  const db=mode==="preview"?null:journal(base+"."+site+".incidents.sqlite");
  const report=()=>({...db.report(),site:db.site,thresholds});
  try{
    if(mode==="report")return console.log(JSON.stringify(report()));
    if(mode==="health"){
      const {health}=report(),now=Date.now();
      console.log(JSON.stringify(health));
      if(![health.success,health.evaluated].every(t=>t>0&&now>=t&&now-t<=thresholds.staleSeconds*1000))process.exitCode=2;
      return;
    }
    if(mode==="rehearse"){
      const view=report();
      return console.log(JSON.stringify(view.transitions.filter(t=>t.notify).map(t=>({localOnly:true,id:t.id,at:t.at,kind:t.kind}))));
    }
    if(mode==="respond"){
      const request=JSON.parse(privateFile(id));
      if(request.site!==db.site||!Number.isSafeInteger(request.generated)||request.generated>Date.now()||Date.now()-request.generated>900000)throw Error();
      db.respond(request.id,operator,request.minutes,Date.now(),request);
      return;
    }
    if(mode==="ack")return db.respond(Number(id),operator,Number(minutes),Date.now());
    do{
      let sample;
      try{sample=await collect(config);}catch(error){if(error instanceof WriterMonitorActive)throw error;sample={metrics:new Map()};}
      const now=Date.now();
      const facts=evaluate(sample.data,sample.timing,sample.metrics,thresholds,now);
      if(!db)return console.log(JSON.stringify(facts));
      db.record(facts,thresholds,now,sample.data);
      if(config.stateDirectory)publish(join(config.stateDirectory,"report.json"),report());
      if(mode==="watch")await delay(60000);
    }while(mode==="watch");
  }finally{db?.close();}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)main(process.argv.slice(2)).catch((error)=>{
  if(error instanceof WriterMonitorActive){console.error(error.message);process.exitCode=1;return;}
  console.error("Monitor stopped. Check private configuration and local journal access.");process.exitCode=1;
});

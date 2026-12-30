import {test} from "node:test";
import assert from "node:assert/strict";
import {mkdtempSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {defaults,evaluate,journal,rules} from "./fleet-monitor.mjs";

test("offline incident transition survives restart, missing evidence, mute and recurrence",()=>{
  const directory=mkdtempSync(join(tmpdir(),"incident-"));
  const path=join(directory,"fixture.sqlite");
  let db=journal(path);
  try{
    const pressure={scope:"host/one",rule:"inodes",severity:"critical",action:"review",value:true};
    db.record([pressure],defaults,1);
    db.close(); db=journal(path);
    db.record([pressure,{...pressure,scope:"host/two"}],defaults,2);
    db.respond(1,"reviewer",1,3);
    db.record([{...pressure,value:null}],defaults,4);
    const first=db.report();
    assert.equal(first.incidents.length,2);
    assert.equal(first.incidents[0].closed,null);
    assert.equal(first.incidents[0].ack,"reviewer");
    db.record([{...pressure,value:false}],defaults,65000);
    db.record([pressure],defaults,65001);
    const report=db.report();
    assert.equal(report.incidents[0].prior,1);
    assert.equal(report.transitions.filter(t=>t.notify).length,4);
    assert.equal(report.transitions.filter(t=>t.kind==="recovered").length,1);
    assert.equal(report.incidents.find(r=>r.scope==="host/two").closed,null);
  }finally{db.close();rmSync(directory,{recursive:true});}
});

test("independent pressure, queue and interruption rules, no live reads",()=>{
  const now=Date.now(),at=new Date(now).toISOString();
  const host={id:"one",observed_at:at,observation_fresh:true,last_observed_healthy:true,backend_binding_status:"bound_observation",
    budget:{runners:1},allocated:{runners:1},runner_states:{held:1},runner_disk_health:[{storage_pool:"fixture",state:"current",
      observed_at:at,expires_at:new Date(now+30000).toISOString(),total_inodes:"500",available_inodes:"1",total_bytes:"100",available_bytes:"94"}]};
  const data={mode:"experimental-ledger",observed_at:at,global:host,states:{failed:2},hosts:[host]};
  const timing={timing:{attempts:[{jobs:[{id:"1",status:"queued",waiting:{nanoseconds:"2000000000000"}}]}]}};
  const result=evaluate(data,timing,new Map([["one",{observed_unix_ms:now,cpu_nonidle_bp:9100,ram_kib:100,available_ram_kib:4}]]),defaults,now);
  for(const rule of ["queue delay","CPU","memory","capacity","failed charges","Inodes","held"])assert.ok(result.find(r=>r.rule===rule)?.value,rule);
  assert.equal(result.find(r=>r.rule==="Bytes").value,false);
  assert.deepEqual(evaluate(null,null,null,defaults,now).map(r=>r.rule),["monitor"]);
  assert.throws(()=>rules({pressure:101}));
});

test("missed monitor cycles are visible on restart",()=>{
  const db=journal(":memory:");
  try{
    db.record([],defaults,1);
    db.record([],defaults,190000);
    assert.equal(db.report().incidents[0].rule,"collection gap");
    db.record([],defaults,250000);
    assert.equal(db.report().incidents[0].closed,250000);
  }finally{db.close();}
});

test("distinct failed native operations survive restarts, overlapping reads and an audit gap",()=>{
  const dir=mkdtempSync(join(tmpdir(),"failure-")),path=join(dir,"events.db");
  let db=journal(path);
  const at=Date.now(),config=rules({failureMinutes:1});
  const pass=(offset,...ids)=>{
    const now=at+offset;
    const data={observed_at:new Date(now).toISOString(),events:ids.map(sequence=>({
      kind:"native_operation_recorded",request_key:String(sequence).repeat(64)+":"+(sequence<=2?"failed":"succeeded"),
      sequence,at:new Date(at+sequence).toISOString()}))};
    db.record([{scope:"fleet",rule:"monitor",value:false}],config,now,data);
  };
  try{
    pass(10,1);db.close();db=journal(path);pass(20,1);pass(30,2,1);
    const first=db.report();
    assert.equal(first.operations.length,2);
    const incident=first.incidents.find(i=>i.rule==="repeated provisioning failures");
    assert.ok(incident);
    assert.throws(()=>db.respond(incident.id,"review",0,at+40,{...incident,opened:0}));
    db.respond(incident.id,"review",0,at+40,incident);
    assert.throws(()=>db.respond(incident.id,"review",0,at+41,incident));
    pass(61000,4);
    assert.equal(db.report().incidents.find(i=>i.id===incident.id).closed,null);
    pass(122000,5,4);
    assert.ok(db.report().incidents.find(i=>i.id===incident.id).closed);
    db.record([{scope:"fleet",rule:"monitor",value:true,severity:"critical",action:"check"}],config,at+123000);
    assert.equal(db.report().health.success,at+122000);
    assert.equal(db.report().health.evaluated,at+123000);
  }finally{db.close();rmSync(dir,{recursive:true});}
});

test("private reports and acknowledgements bind the journal without making an HTTP request",async()=>{
  const {writeFileSync}=await import("node:fs");
  const {spawnSync}=await import("node:child_process");
  const {fileURLToPath}=await import("node:url");
  const {createHash}=await import("node:crypto");
  const dir=mkdtempSync(join(tmpdir(),"local-report-"));
  try{
    const origin="fixture-only";
    const file=join(dir,"config.json"),request=join(dir,"request.json");
    writeFileSync(file,JSON.stringify({origin,stateDirectory:dir}),{mode:0o600});
    const key=createHash("sha256").update(origin).digest("hex").slice(0,16);
    const db=journal(join(dir,"fleet."+key+".incidents.sqlite"));
    const now=Date.now();
    db.record([{scope:"fleet",rule:"monitor",value:true,severity:"critical",action:"inspect"}],defaults,now);
    db.close();
    const run=(mode,...args)=>spawnSync(process.execPath,[fileURLToPath(new URL("./fleet-monitor.mjs",import.meta.url)),mode,file,...args],{encoding:"utf8"});
    const report=JSON.parse(run("report").stdout);
    assert.equal(run("health").status,2);
    assert.equal(JSON.parse(run("rehearse").stdout)[0].localOnly,true);
    const body={...report.incidents[0],generated:report.generated,site:report.site,minutes:0};
    writeFileSync(request,JSON.stringify({...body,site:"wrong"}),{mode:0o600});
    assert.equal(run("respond",request,"operator").status,1);
    writeFileSync(request,JSON.stringify(body));
    assert.equal(run("respond",request,"operator").status,0);
    assert.equal(JSON.parse(run("report").stdout).incidents[0].ack,"operator");
  }finally{rmSync(dir,{recursive:true});}
});

test("standalone monitor declines an active writer evaluator even if the report was too large",async()=>{
 const {checkEvaluator}=await import("./fleet-monitor.mjs");
 assert.throws(()=>checkEvaluator({incidents:{}}),/active writer/);
 assert.throws(()=>checkEvaluator({},"writer"),/active writer/);
 assert.doesNotThrow(()=>checkEvaluator({}));
});

test("producer freshness can be shorter than the overview and disk validity windows",()=>{
  const now=Date.now(), at=new Date(now).toISOString();
  const host={id:"one",observed_at:at,observation_fresh:true,last_observed_healthy:true,
    backend_binding_status:"bound_observation",budget:{runners:1},allocated:{runners:0},
    runner_disk_health:[{storage_pool:"fixture",state:"current",
      observed_at:new Date(now-31000).toISOString(),expires_at:new Date(now+30000).toISOString(),
      total_inodes:"100",available_inodes:"95",total_bytes:"100",available_bytes:"95"}]};
  const data={mode:"experimental-ledger",observed_at:at,global:host,states:{},hosts:[host]};
  function read(observed_unix_ms){
    const samples=new Map([["one",{observed_unix_ms,cpu_nonidle_bp:100}]]);
    const facts=evaluate(data,null,samples,rules({staleSeconds:30}),now);
    return rule=>facts.find(f=>f.rule===rule).value;
  }
  const late=read(now-31000);
  assert.equal(late("CPU"),null);
  assert.equal(late("Bytes"),null);
  assert.equal(late("storage feed"),true);
  assert.equal(late("OS feed"),true);
  host.runner_disk_health[0].observed_at=at;
  const fresh=read(now);
  assert.equal(fresh("CPU"),false);
  assert.equal(fresh("Bytes"),false);
});

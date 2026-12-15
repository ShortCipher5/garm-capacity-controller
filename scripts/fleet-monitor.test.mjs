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

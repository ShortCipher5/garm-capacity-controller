import {test} from "node:test";
import assert from "node:assert/strict";
import {supportEvidence,sameTeam} from "./team-support.js";

test("support evidence has the same closed field list across authorization levels",()=>{
  for (const role of ["developer","fleet_admin"]) {
    const v={role,generation:1,revision:2,scope:"private",policy:{token:"secret"},
      pools:[{pool:"private",held:3}],history:[{reason:"machine address"}],
      charged:{runners:2,cpu_millis:4,ram_mib:5}};
    assert.deepEqual(supportEvidence(v,{holds:true}),{version:1,unresolvedOrRetiring:3});
    assert.deepEqual(supportEvidence(v,{usage:true}),{version:1,usage:{slots:2,cpuMillis:4,memoryMiB:5,diskMiB:0}});
    for(const change of [{role:"auditor"},{generation:2},{revision:3},{scope:"other"},{expires_unix:1}])
      assert.equal(sameTeam(v,{...v,...change}),false);
    assert.throws(()=>supportEvidence({...v,pools:[{held:"private"}]},{holds:true}));
  }
});

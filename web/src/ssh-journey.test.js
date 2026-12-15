import test from "node:test";
import assert from "node:assert/strict";
import {matchingSetup,setupProgress} from "./ssh-journey.js";

test("setup hints need one exact pinned transport and a current revision",()=>{
  const observed={address:"192.0.2.42",port:22,host_key_fingerprint:"SHA256:"+"a".repeat(43)};
  const candidate={...observed,target_revision:"b".repeat(64)};
  assert.equal(matchingSetup([candidate],observed),candidate);
  assert.equal(matchingSetup([candidate,candidate],observed),null);
  for(const delta of [{port:2222},{host_key_fingerprint:null},{address:"192.0.2.43"},{target_revision:""}])
    assert.equal(matchingSetup([{...candidate,...delta}],observed),null);
});
test("setup progress belongs to the current running receipt",()=>{
  const progress={step:"verifying_connector",since:"2026-01-10T12:00:00Z",review_digest:"a".repeat(64)};
  const row={progress,running:true,last_attempt:{review_digest:progress.review_digest}};
  assert.match(setupProgress(row),/Checking the private connector/);
  assert.equal(setupProgress({...row,running:false}),"");
  assert.equal(setupProgress({...row,last_attempt:{review_digest:"b".repeat(64)}}),"");
});

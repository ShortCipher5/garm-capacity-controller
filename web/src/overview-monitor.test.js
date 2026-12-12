import assert from "node:assert/strict";
import test from "node:test";
import {overviewProjection} from "./overview-monitor.js";

const at = "2026-12-12T12:00:00Z";
const now = Date.parse(at);
const iso = offset => new Date(now + offset).toISOString();
const host = {id:"test-a", observation_fresh:true, observed_at:iso(-1000), observation_valid_until:iso(25000),
  runner_disk_health:[{storage_pool:"fixture",state:"current",observed_at:iso(-1000),expires_at:iso(5000),
    total_bytes:"1000",available_bytes:"0",total_inodes:"20",available_inodes:"1"}]};
const data = {observed_at:at,hosts:[host]};

test("server health and filesystem pressure age independently without altering recorded evidence", () => {
  const initial = overviewProjection(data,now,false);
  assert.equal(initial.next,now + 5000);
  assert.equal(initial.hosts[0].diskRows[0].availableBytes,0n);
  const oldDisk = overviewProjection(data,initial.next,false);
  assert.equal(oldDisk.hosts[0].diskRows[0].availableBytes,undefined);
  assert.equal(oldDisk.hosts[0].observation_fresh,true);
  assert.equal(oldDisk.next,now + 25000);
  assert.equal(overviewProjection(data,oldDisk.next,false).hosts[0].observation_fresh,false);
  const interrupted = overviewProjection(data,now,true).hosts[0];
  assert.equal(interrupted.observation_fresh,false);
  assert.deepEqual(interrupted.diskRows,[]);
  assert.equal(host.observation_fresh,true);
});

test("freshness cannot appear from future, missing, stale or malformed observations", () => {
  for (const fields of [{observed_at:iso(1)}, {observed_at:"0001-01-01T00:00:00Z"},
    {observation_valid_until:"unknown"}, {observation_valid_until:iso(-1)}, {observation_fresh:false}]) {
    const projection = overviewProjection({...data,hosts:[{...host,...fields}]},now,false);
    assert.equal(projection.hosts[0].observation_fresh,false);
  }
  const legacy = structuredClone(data);
  delete legacy.hosts[0].observation_valid_until;
  assert.equal(overviewProjection(legacy,now+60000,false).hosts[0].observation_fresh,false);
});

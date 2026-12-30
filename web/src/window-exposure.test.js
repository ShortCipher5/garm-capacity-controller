import {test} from "node:test";
import assert from "node:assert/strict";
import {recurring} from "./resource-report.js";

test("heavy occupancy clips to each UTC window without filling missing weeks",()=>{
  const hour=3600000,start=Date.UTC(2026,10,8,9),at=start-168*hour;
  const job={server:"one",profile:"large",execution_ns:"3600000000000",
    repository_id:"2",started_at:new Date(at+hour/2).toISOString(),
    completed_at:new Date(at+hour*1.5).toISOString()};
  const jobs=[job,{...job,assignment_conflict:true}];
  const windows=recurring(jobs,start,1,start-hour,"large");
  assert.deepEqual(windows.map(w=>w.coveredWeeks),[1,1,0]);
  assert.deepEqual(windows.map(w=>w.history[3].heavySlotSeconds),[1800,1800,null]);
  assert.equal(windows[0].history[3].heavyJobs,1);
  assert.equal(recurring(jobs,start,1,start-hour)[0].history[3].heavyJobs,null);
});

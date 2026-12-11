import test from "node:test";
import assert from "node:assert/strict";
import {reviewRecordedRunnerSizing} from "./ci-health-runner-sizing.js";

test("runner sizing review is scoped to a measured completed execution and the original profile", () => {
  const job = {profile:"compile", revision:"42", completed_at:"2026-02-01T00:04:00Z", allocated_millicpu:"2000", allocated_ram_mib:"1024",
    measured_runner_allocation:{samples:8, window_ns:"200000000000",
      cpu:{average_millicpu:"1800",peak_interval_millicpu:"1900",covered_ns:"180000000000"},
      ram:{mean_bytes:"966367642",sample_peak_bytes:"1073741824",covered_ns:"200000000000"}}};
  assert.deepEqual(reviewRecordedRunnerSizing(job),[{dimension:"CPU",percent:"90",coverage:"90"},{dimension:"memory",percent:"90",coverage:"100"}]);
  for (const update of [j=>delete j.profile,j=>delete j.revision,j=>delete j.completed_at,j=>delete j.measured_runner_allocation,
    j=>j.measured_runner_allocation.samples=3, j=>j.measured_runner_allocation.window_ns="55000000000"]) {
    const copy=structuredClone(job); update(copy); assert.deepEqual(reviewRecordedRunnerSizing(copy),[]);
  }
  const spike=structuredClone(job);
  spike.measured_runner_allocation.cpu.covered_ns="179999999999";
  spike.measured_runner_allocation.ram.mean_bytes="52428800";
  assert.deepEqual(reviewRecordedRunnerSizing(spike),[]);
});

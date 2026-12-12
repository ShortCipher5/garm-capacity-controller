import assert from "node:assert/strict";
import { test } from "node:test";
import { validateFleetHistory } from "./fleet-observation-client.js";

test("retained server observations preserve zero, absent metrics and the two source timestamps", () => {
  const sampledAt = "2026-12-11T04:00:00Z";
  const point = { sampled_at: sampledAt, os: { observed_unix_ms: Date.parse(sampledAt) - 500, load_1_milli: 0 },
    runner_observed_at: "2026-12-11T03:59:58Z", runner_states: { active: 0, idle: 1, provisioning: 0, retiring: 0, held: 1, reserved: 0, other: 0 } };
  assert.deepEqual(validateFleetHistory([point]), [point]);
  assert.equal("root_read_bytes_per_second" in validateFleetHistory([point])[0].os, false);
  for (const bad of [null, [point, point], [{ ...point, os: { ...point.os, load_1_milli: -1 } }],
    [{ ...point, os: { ...point.os, observed_unix_ms: Date.parse(sampledAt) + 5000 } }],
    [{ ...point, runner_states: { ...point.runner_states, active: null } }]]) assert.throws(() => validateFleetHistory(bad), /unsupported observation/);
});

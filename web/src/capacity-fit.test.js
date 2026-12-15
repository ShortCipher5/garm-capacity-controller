import test from "node:test";
import assert from "node:assert/strict";
import {capacityFit} from "./capacity-fit.js";
test("preview clamps at the tightest budget, including storage and current charges", () => {
  const budget = {
    cpu_millis: 8000,
    ram_mib: 16384,
    runners: 5,
    disk_mib: 120,
  };
  const charge = { cpu_millis: 500, ram_mib: 8192, runners: 1, disk_mib: 80 };
  const size = { cpu_millis: 1000, ram_mib: 4096, disk_mib: 30 };
  assert.equal(capacityFit(budget, charge, size), 1);
  assert.equal(capacityFit({ ...budget, disk_mib: 0 }, charge, size), 2);
  assert.equal(capacityFit({ ...budget, runners: 0 }, charge, size), 0);
  assert.equal(capacityFit({}, charge, size), null);
});

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("./dashboard.js", import.meta.url), "utf8");

function fixture(row, placement) {
  const nodes = new Map();
  const node = () => ({ children: [], append(...items) { this.children.push(...items); },
    addEventListener() {}, setAttribute() {} });
  const get = id => {
    if (!nodes.has(id)) nodes.set(id, node());
    return nodes.get(id);
  };
  let elapsed = 0;
  const context = vm.createContext({
    document: { getElementById: get, createElement: node, addEventListener() {} },
    setInterval() {}, setTimeout() {},
  });
  vm.runInContext(source + "\nthis.render = renderHostPressure; this.expire = checkMeasurementExpiry;", context);
  context.render({
    observed_at: "2026-12-05T10:00:01Z",
    host_pressure: [{ host: "east", ...row }],
    host_pressure_placement: placement,
  }, () => elapsed);
  const children = get("host-pressure-rows").children[0].children;
  return { children, expire() { elapsed = 1000; context.expire(); } };
}

test("only known stages matching the status get plain operator labels", () => {
  const expected = [
    ["awaiting_review", "Checking the host with both reviewers."],
    ["review_unavailable", "Host review is unavailable."],
    ["awaiting_capture", "Waiting for a host pressure reading."],
    ["capture_unavailable", "The host pressure reading could not be collected."],
  ];
  for (const [stage, label] of expected) {
    const { children } = fixture({ status: "unavailable", stage });
    assert.equal(children[2].textContent, label);
  }
  for (const stage of [undefined, "current", "<b>private detail</b>", { stage: "awaiting_review" }]) {
    const { children } = fixture({ status: "unavailable", stage });
    assert.equal(children.length, 2);
    assert.equal(children[1].textContent, "Host pressure measurements are unavailable.");
  }
});

test("a current label needs a valid sample and changes when the browser expires the reading", () => {
  const meta = { status: "current", last_observed_at: "2026-12-05T10:00:00Z",
    sample_expires_at: "2026-12-05T10:00:02Z", sample_remaining_ms: 1000,
    readings: { memoryAvailableBytes: 0 } };
  const stage = fixture({ ...meta, stage: "current" });
  assert.match(stage.children[1].textContent, /RAM available 0 MiB/);
  assert.equal(stage.children[2].textContent, "Host pressure reading is current.");
  stage.expire();
  assert.doesNotMatch(stage.children[1].textContent, /RAM available/);
  assert.equal(stage.children[2].textContent, "The previous host pressure reading has expired.");
  const expired = fixture({ ...meta, stage: "current", sample_remaining_ms: 0 });
  assert.equal(expired.children[2].textContent, "The previous host pressure reading has expired.");
  const legacy = fixture(meta);
  legacy.expire();
  assert.equal(legacy.children.length, 2);
});

test("stale snapshots never display readings", () => {
  const { children } = fixture({ status: "stale", stage: "stale", readings: { memoryAvailableBytes: 0 } });
  assert.match(children[1].textContent, /stale/);
  assert.equal(children[2].textContent, "The previous host pressure reading has expired.");
});

test("an unconfigured pressure source is distinct from generic unavailability", () => {
  const absent = fixture({ status: "unavailable", stage: "source_not_configured",
    readings: { memoryAvailableBytes: 0 } });
  assert.equal(absent.children[1].textContent, "No host pressure source is configured.");
  assert.equal(absent.children.length, 2);
  const failed = fixture({ status: "unavailable" });
  assert.equal(failed.children[1].textContent, "Host pressure measurements are unavailable.");
  const stale = fixture({ status: "stale", stage: "source_not_configured" });
  assert.match(stale.children[1].textContent, /stale/);
});

test("the current host shows the held advisory and exact recovery revision", () => {
  const { children } = fixture({ status: "unavailable" }, {
    host: "east", reason: "healthy_recovery_requires_operator", hold_revision: 7,
  });
  assert.match(children[2].textContent, /operator must confirm recovery.*Hold revision 7/);
  const foreign = fixture({ status: "unavailable" }, {
    host: "different", reason: "sustained_pressure_held", hold_revision: 7,
  });
  assert.equal(foreign.children.length, 2);
});

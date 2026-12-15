import test from "node:test";
import assert from "node:assert/strict";
import { readResourceChange, templateImpact } from "./policy-templates.js";

test("review separates followers and local overrides, including disabled overrides", () => {
  const hosts = [
    { id: "b", fair_use_parent: "fleet", fair_use_override: true },
    { id: "a", fair_use_parent: "fleet" },
    { id: "c", fair_use_parent: "builders" },
    { id: "d" },
  ];
  assert.deepEqual(templateImpact(hosts, "fleet"), { affected: ["a"], overrides: ["b"] });
});

test("class creation cannot silently replace an existing template", () => {
  const form = new FormData();
  form.set("resourceSource", "template");
  form.set("newClass", "");
  form.set("parent", "builders");
  form.set("windowRules", "60=50");
  assert.throws(() => readResourceChange(form, { builders: {} }), /new class/);
  assert.equal(readResourceChange(form, {}).fair_use.windows[0].limit_bp, 5000);
  form.set("resourceSource", "inherit");
  assert.deepEqual(readResourceChange(form, {}), { action: "host_fair_use_parent", parent: "builders" });
});

import { readFairUse } from "./fair-use.js";

export function readResourceChange(form, templates) {
  const source = form.get("resourceSource");
  if (source === "local") return { fair_use: readFairUse(form) };
  if (source === "inherit") {
    return { action: "host_fair_use_parent", parent: String(form.get("parent")) };
  }
  const parent = String(form.get("parent"));
  if (form.has("newClass") && (parent === "fleet" || Object.hasOwn(templates, parent))) {
    throw Error("Choose a new class name or select an existing policy to edit.");
  }
  return { action: "fair_use_template", parent, fair_use: readFairUse(form) };
}

export function templateImpact(hosts, parent) {
  const affected = [], overrides = [];
  for (const host of hosts) {
    if (host.fair_use_parent !== parent) continue;
    (host.fair_use_override ? overrides : affected).push(host.id);
  }
  return { affected: affected.sort(), overrides: overrides.sort() };
}

// Private reviewer notes. Neither a receipt nor an authorization input.
/** @type {[string,string,string,string[]][]} */
export const criteria = [
  ["Installation and upgrade", "Host custodian", "Isolation, fresh challenge, observers and baseline", ["Writer","Controller","Provisioner","Storage","Stock","Image","Observer"]],
  ["Management UI", "UI reviewer", "Two hosts, shared limits, revocation and restart readback", ["Writer","Controller","Stock"]],
  ["Original turnover", "Workflow owner", "A1, B and A2 exact runner, retirement and successor", ["Writer","Controller","Provisioner","Storage","Stock","Image"]],
  ["Concurrent sizes", "Writer operator", "Held sibling, blocked third job and physical floors", ["Writer","Controller","Provisioner","Storage","Image"]],
  ["Prepared and idle", "Capacity operator", "Cold, prepared and stock idle charging through withdrawal", ["Writer","Controller","Provisioner","Storage","Stock","Image"]],
  ["Measurement", "Observer reviewer", "Original job correlation, expiry, coverage and retention", ["Observer","Writer","Controller","Image","Stock"]],
  ["Disabled recovery", "Independent recovery reviewer", "Drain, native cleanup, consistent copy and rollback", ["Writer","Controller","Provisioner","Storage","Stock"]],
];
export const components = ["Console", ...new Set(criteria.flatMap(c => c[3]))];
export const modes = ["Fixed","On demand","Concurrent","First birth","Prepared","Stock idle"];
export const outcomes = ["Missing","Blocked","Observed","Unverified"];
const fields = ["Site alias","Release","Topology","Reviewer"];
const scope = ["Site alias","Host","backend","Topology","mode"];
const exact = (obj, keys) => obj && typeof obj === "object" && !Array.isArray(obj) &&
  Object.keys(obj).length === keys.length && keys.every(k => Object.hasOwn(obj,k));
const name = s => typeof s === "string" && s.trim() === s && s.length > 0 &&
  s.length <= 60 && !/[\x00-\x1f\x7f]/.test(s);

export function records(value) {
  const legacy = [...fields,"backend","mode","date"];
  if (!Array.isArray(value) || value.length > 200) throw Error();
  for (const row of value) {
    if (!fields.every(k => name(row?.[k])) || !["DIR","ZFS"].includes(row.backend) ||
        !modes.includes(row.mode) || typeof row.date !== "string" ||
        !/^\d{4}-\d{2}-\d{2}$/.test(row.date) ||
        new Date(row.date).toISOString().slice(0,10) !== row.date) throw Error();
    if (exact(row,legacy)) continue;
    if (!exact(row,[...legacy,"Host","versions","results"]) || !name(row.Host) ||
        !exact(row.versions,components) || !components.every(k => row.versions[k] === "" || name(row.versions[k])) ||
        !exact(row.results,criteria.map(c => c[0]))) throw Error();
    for (const item of Object.values(row.results)) {
      if (!exact(item,["state","reference"]) || !outcomes.includes(item.state) ||
          !(name(item.reference) || (item.state !== "Observed" && item.reference === ""))) throw Error();
    }
  }
  return value;
}
export function recordKey(row) {
  return JSON.stringify([...scope.map(k => row[k]), row.Release, row.date, row.Reviewer,
    ...components.map(k => row.versions?.[k]), ...criteria.map(([k]) => {
      const item = row.results?.[k];
      return [item?.state,item?.reference];
    })]);
}

export function renewal(original, candidate) {
  const different = scope.filter(k => !original[k] || original[k] !== candidate[k]);
  return criteria.map(([title,owner,behavior,dependencies]) => {
    const prior = original.results?.[title], next = candidate.results?.[title];
    const change = [], unknown = [];
    for (const k of dependencies) {
      if (!original.versions?.[k] || !candidate.versions?.[k]) unknown.push(k);
      else if (original.versions[k] !== candidate.versions[k]) change.push(k);
    }
    const findings = [];
    if (different.length) findings.push("Separate evidence required for " + different.join(", "));
    if (original.date > candidate.date) findings.push("Earlier candidate date. Check chronology");
    if (prior?.state !== "Observed") findings.push("No verified prior observation to retain");
    if (unknown.length) findings.push("Obtain versions for " + unknown.join(", "));
    if (change.length) findings.push("Review affected behavior and renewed proof for " + change.join(", "));
    if (!findings.length) findings.push("Retain prior observation for reviewer comparison");
    const ui = original.versions?.Console;
    if (!ui || !candidate.versions?.Console || ui !== candidate.versions.Console)
      findings.push("Review display and role visibility separately. No physical rerun for display alone");
    if (next?.state !== "Observed") findings.push("Candidate evidence " + (next?.state || "missing").toLowerCase());
    else findings.push("Verify candidate reference independently");
    return {title,owner,behavior,dependencies,prior,next,findings};
  });
}

import {repositoryTransitions} from "./broker-policy-assistance.js";
import {repositoryCatalogID} from "./repository-catalog-client.js";

function validate(rows) {
  if (!Array.isArray(rows) || rows.length > 1000 ||
      new Set(rows.map(r=>r.id)).size !== rows.length ||
      rows.some(r=>!repositoryCatalogID(r.id)||!repositoryCatalogID(r.owner_id)||
        ![r.owner,r.name].every(v=>typeof v==="string"&&/^[\w.-]{1,100}$/.test(v)))) {
    throw Error("Invalid identity set");
  }
}

export function installationDiff(previous, candidate, usage=[]) {
  validate(previous);
  validate(candidate);
  const changes = repositoryTransitions(previous,candidate).map(change=>{
    const next = candidate.find(r=>r.id===change.id);
    // Only retain discovery intent. A renamed repository needs a fresh
    // detail read and a new native link check before any selection.
    const carry = next && ["unchanged","renamed"].includes(change.state) &&
      next.archived===false && next.disabled===false;
    return {...change, proposed:carry?{id:next.id,owner_id:next.owner_id,owner:next.owner,name:next.name}:null,
      historical:usage.filter(u=>u.repository_id===change.id).length};
  });
  return {changes, gained:candidate.filter(r=>!previous.some(p=>p.id===r.id)),
    lost:previous.filter(r=>!candidate.some(p=>p.id===r.id))};
}

// Fixture receipts are deliberately restricted to status and scalar revisions.
export function onboardingReceipt(revision,row,evidence={}) {
  if (!Number.isSafeInteger(revision)||revision<1) throw Error("Invalid revision");
  validate([row]);
  const facts = ["discovery","registration","route","workflow"];
  const checks = facts.map((name,index)=>{
    const fact=evidence[name];
    const version=Number.isSafeInteger(fact?.revision)&&fact.revision>0?fact.revision:null;
    let status="missing";
    if(fact) {
      if(version!==revision) status="expired";
      else if(fact.id!==row.id||fact.owner_id!==row.owner_id) status="identity mismatch";
      else if(index===0 && (row.archived!==false || row.disabled!==false)) status="access held";
      else if(fact.approved!==true) status="held";
      else if(index>0 && (typeof fact.registration!=="string" || !fact.registration.trim() || fact.registration!==evidence.registration?.registration)) status="link unverified";
      else if(index>1 && (typeof fact.pool!=="string" || !fact.pool.trim() || fact.pool!==evidence.route?.pool)) status="route unverified";
      else if(index===3 && !repositoryCatalogID(fact.workflow)) status="workflow unverified";
      else status="confirmed";
    }
    return {name,version,status};
  });
  return {simulation:true, revision, checks, firstUnresolved:checks.find(c=>c.status!=="confirmed")?.name??null};
}

// Every original retains its own historical authority evidence. The
// replacement can only block discovery, never promote a new registration.
export function compareInstallations(f) {
  const diff=installationDiff(f.previous,f.candidate,f.usage);
  const receipts=f.previous.map((row,i)=>{
    const evidence=f.evidence?.[row.id];
    const original=onboardingReceipt(f.revision,row,evidence);
    const change=diff.changes[i];
    const discovery=change.proposed && change.state==="unchanged"
      ? original.checks[0]
      : {name:"discovery",version:f.revision,status:change.proposed?"rename review":"access held"};
    const checks=[discovery,...original.checks.slice(1)];
    return {original,candidate:{simulation:true,revision:f.revision,checks,
      firstUnresolved:checks.find(c=>c.status!=="confirmed")?.name??null}};
  });
  return {diff,receipts};
}

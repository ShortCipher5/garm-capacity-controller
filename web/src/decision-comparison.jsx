import React from "react";

function describe(event,c,conflict) {
  if(!event || !c)return "No candidate evidence";
  const d=event.decision, at=Date.parse(event.occurred_at);
  const from=Date.parse(d.snapshot_at),until=Date.parse(d.snapshot_valid_until);
  const known=Number.isFinite(from) && Number.isFinite(until) && Number.isFinite(at);
  const stale=known && (at<from || at>=until);
  const reasons=[...(c.reasons||[])];
  const missing=[], limits=[];
  for(const [k,label] of Object.entries({cpu_millis:"CPU",memory_bytes:"memory",disk_bytes:"disk",runners:"slots"})){
    const [limit,used,need]=[c.capacity?.[k],c.reserved?.[k],c.requested?.[k]];
    if(![limit,used,need].every(n=>Number.isSafeInteger(n) && n>=0))missing.push(label);
    else if(limit-used<need)limits.push(label);
  }
  const text=[];
  if(conflict || event.confidence==="inferred")text.push("Identity or source unverified");
  if(!known)text.push("Freshness unknown");
  if(stale)text.push("Stale snapshot at evaluation");
  if(d.refusal)text.push(d.refusal);
  if(c.selected)text.push("Proposed only");
  else if(c.eligible===false)text.push("Blocked");
  else if(c.eligible!==true)text.push("Eligibility unknown");
  else if(!text.length && !limits.length && !missing.length && !reasons.length)
    text.push("Eligible in this recorded policy");
  if(limits.length)text.push("First physical limit · "+limits[0],...limits.slice(1).map(k=>"Also limited by "+k));
  if(missing.length)text.push("Unverified fit · "+missing.join(", "));
  if(c.higher_priority_competitor)text.push("Higher repository priority proposed on this host. Check group rank and aging");
  return [...new Set([...text,...reasons])].join(" · ") || "Review recorded decision";
}

export function DecisionComparison({selected,job,Grid}){
  const [latest,prior]=selected;
  const rows=new Map();
  for(const event of [prior,latest])for(const c of event?.decision?.candidates||[]){
    const scope=[c.group||event.group||"?",c.profile||"?",c.server,c.pool];
    const key=JSON.stringify(scope);
    const item=rows.get(key)||{scope};
    item[event===prior?"before":"after"]=c;
    rows.set(key,item);
  }
  return <section>
    <h4>Placement history · job {job.job} · attempt {job.attempt??"unknown"}</h4>
    <p>{prior?"Previous policy "+prior.decision.policy_revision+" → ":"No prior decision. "}
      Latest policy {latest.decision.policy_revision}. Historical evidence cannot promise current space.
      A competing proposal alone cannot prove the reason for delay.</p>
    {[prior,latest].map((event,i)=>event && <p key={i}>{i?"Latest":"Previous"} · {event.occurred_at} ·
      {event.decision.refusal||"See candidate details"} · validity through {event.decision.snapshot_valid_until||"unknown"}</p>)}
    {rows.size>0 && <Grid head={["Group / profile / host / pool","Previous","Latest"]}
      rows={[...rows.values()].map(r=>[r.scope.join(" / "),describe(prior,r.before,job.conflicts.length),
        describe(latest,r.after,job.conflicts.length)])}/>}
    <a href="#original-decision">Inspect recorded ranks, charges and competitors</a>
  </section>;
}

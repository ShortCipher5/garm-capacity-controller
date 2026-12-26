import React from "react";
import {dependencies} from "./repository-journey.js";
import {scopeStatus} from "./fleet-scopes.js";

export function RepositoryJourney({row,scenario,historical=false}){
  const {repo,pools,groups,jobs,lanes,scopes}=dependencies(row,scenario);

  const held=repo?.placement_hold||repo?.over_limit_new_placements_stopped||repo?.controller_max_runners===0;
  const next=!row.registration?["servers","GARM administrator · verify registration"]:
    !repo?["scaling-limits","Fleet reader · load scaling limits and verify the original UUID"]:
    !pools.length?["garm-management","Registration operator · commission a disabled pool"]:
    !groups?.length?["broker-policy","Policy owner · review group membership"]:
    held?["garm-management","Capacity operator · inspect pause and outstanding charges"]:
    !scopes?.some(s=>s.status==="placements_enabled")?["garm-management","Writer operator · review the commissioned route and workflow approval"]:
    ["daily-jobs","Workflow owner · verify labels, eligible job and assignment"];
  return <div>
    {!historical&&<p>Discovery checked · {row.registration?"Native link checked "+row.registrationObservedAt:"No verified link. Discovery grants no capacity."}</p>}
    {row.registration&&<>
      <p>GARM {row.registration} · pools {pools?.length??"unverified"} · groups {groups?.map(g=>g.name).join(", ")||(repo&&groups?"none":"unknown")} · repository {repo?(held?"paused or held":"positive ceiling"):"status unknown"} · charged {repo?.live_allocated_runners??"unknown"}</p>
      {repo?.pools?.map(p=><p key={p.pool_id}>{p.pool_id} · {p.size_profile||"unknown size"} · stock {p.upstream_garm?.enabled===true?"enabled":p.upstream_garm?"disabled":"unknown"} · {p.placement_hold||("ceiling "+p.controller_max_runners)} · preparation {p.preparation_state||"unknown"}</p>)}
      {scopes?.map(s=><p key={s.host+s.pool_id}>{s.host} · {s.pool_id} · {scopeStatus[s.status]}</p>)}
      {!scopes?.length&&<p>Writer readiness unverified. Load commissioned pools and matching limits.</p>}
    </>}
    <p>Workflow and eligible job evidence · {lanes?.map(l=>l.workflow_id+" / "+l.job_id+" · "+l.state).join(", ")||"unverified. Check the writer allowlist and labels."}</p>
    <p>Observed jobs · {jobs?.map(j=>j.workflow+" / "+j.job+" · "+j.state).join(", ")||(jobs?"none in this sample":"unavailable")}. Job activity alone cannot prove this route.</p>
    {historical?<a href="#withdrawal">Review original obligations before withdrawal</a>:<a href={"#"+next[0]}>{next[1]}</a>}
  </div>;
}

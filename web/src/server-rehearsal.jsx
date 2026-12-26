import React, { useState } from "react";
import { replacementPlan, remaining } from "./server-rehearsal.js";
import { completeRunnerStates } from "./server-runner-states.jsx";
import { drainView, hostPauseReasons } from "./lifecycle.js";
const units = (x) =>
  x
    ? [x.cpu_millis, x.ram_mib, x.disk_mib, x.runners]
        .map((n) => n ?? "—")
        .join(" / ")
    : "unknown";
export function ReplacementReview({ data, scaling, read }) {
  const [addition, setAddition] = useState(false),
    [source, from] = useState(""),
    [target, to] = useState(""),
    [chosen, stage] = useState([]),
    [failed, outage] = useState(false),
    [minutes, duration] = useState("");
  const model = replacementPlan(
    data,
    scaling,
    source,
    target,
    chosen,
    failed,
    addition,
  );
  const original = model?.original;
  const withdrawal = original ?? model?.target;
  const drain = drainView(withdrawal?.drain_assessment);
  const observed =
    withdrawal?.allocated && completeRunnerStates(withdrawal)
      ? withdrawal.runner_states
      : null;
  const picks = (label, value, disable, change) => (
    <label>
      {label}
      <select
        value={value}
        onChange={(e) => {
          stage([]);
          change(e.target.value);
        }}
      >
        <option value="">Choose server</option>
        {data.hosts.map((h) => (
          <option key={h.id} disabled={h.id === disable}>
            {h.id}
          </option>
        ))}
      </select>
    </label>
  );
  const windowHours =
    minutes !== "" &&
    Number.isSafeInteger(+minutes) &&
    +minutes >= 0 &&
    +minutes <= 43200
      ? +minutes / 60
      : null;
  return (
    <details className="card">
      <summary>Rehearse server replacement</summary>
      <p>
        Compare enrolled servers, including a disabled candidate. This local
        simulation changes nothing. No route, workload, site approval or storage
        qualification transfers. Review DIR and ZFS independently.
      </p>
      <label>
        <input
          type="checkbox"
          checked={addition}
          onChange={(e) => {
            setAddition(e.target.checked);
            from("");
            to("");
            stage([]);
            outage(false);
            duration("");
          }}
        />{" "}
        Add a server while retaining the existing fleet
      </label>
      {addition && (
        <p>
          Enroll the candidate disabled after checking its connector and
          storage. Select it here to compare new pool demand against all
          existing hosts. Check its current assignments before withdrawing it.
        </p>
      )}
      <div className="daily-controls">
        {!addition && picks("Original server", source, target, from)}
        {picks(
          addition ? "Additional server" : "Replacement server",
          target,
          source,
          to,
        )}
      </div>
      {model && (
        <>
          <SiteComparison key={JSON.stringify([source,target,data.policy_revision,data.observed_at,addition])}
            hosts={[original,model.target].filter(Boolean)} read={read} revision={data.policy_revision}/>
          <p>
            CPU millicores / memory MiB / disk MiB / slots. Unbounded disk
            prevents a bounded fit estimate.
          </p>
          {[original, model.target, ...model.peers].filter(Boolean).map((h) => {
            const counts =
              h.allocated && completeRunnerStates(h) ? h.runner_states : null;
            const gates = hostPauseReasons(h, data);
            return (
              <div key={h.id}>
                <p>
                  <strong>{h.id}</strong> · {h.mode} · budget {units(h.budget)}{" "}
                  · charged {units(h.allocated)} · remaining{" "}
                  {units(remaining(h))}
                </p>
                {h !== original && h !== model.target && (
                  <p>
                    Remaining in fallback scenario ·{" "}
                    {units(model.fallback.get(h.id))}
                  </p>
                )}
                {h !== withdrawal && (
                  <p>
                    Active {counts?.active ?? "unknown"} · idle{" "}
                    {counts?.idle ?? "unknown"} · held{" "}
                    {counts?.held ?? "unknown"} · provisioning{" "}
                    {counts?.provisioning ?? "unknown"} · reserved{" "}
                    {counts?.reserved ?? "unknown"} · retiring{" "}
                    {counts?.retiring ?? "unknown"}
                  </p>
                )}
                {gates.length > 0 && (
                  <details>
                    <summary>
                      Review {h.id} before placement ({gates.length})
                    </summary>
                    {gates.map((g) => (
                      <p key={g}>{g}</p>
                    ))}
                  </details>
                )}
              </div>
            );
          })}
          {withdrawal && (
            <>
              <p>
                {addition ? "Candidate" : "Original"} obligations · active {observed?.active ?? "unknown"} ·
                idle {observed?.idle ?? "unknown"} · held{" "}
                {observed?.held ?? "unknown"} · retiring{" "}
                {observed?.retiring ?? "unknown"} · unobserved reservations{" "}
                {drain?.unobserved ?? "unknown"} · unreserved inventory{" "}
                {drain?.unreserved ?? "unknown"} · provisioning{" "}
                {observed?.provisioning ?? "unknown"} · reserved{" "}
                {observed?.reserved ?? "unknown"}.
                {!drain && " Drain assessment unavailable. Keep retirement blocked."}
              </p>
              {drain?.blockers.map((b, i) => (
                <p key={i}>{b.action}</p>
              ))}
            </>
          )}
          <p>
            Even with new claims paused, a registered idle runner may accept a
            job. Verify every registration, original release and inventory
            before retirement. Recent receipts are a bounded window.
          </p>
          <label>
            <input
              type="checkbox"
              checked={failed}
              onChange={(e) => outage(e.target.checked)}
            />{" "}
            {addition
              ? "Simulate withdrawing the additional server"
              : "Simulate replacement unavailable"}
          </label>
          {original && (
            <>
              <label>
                Single-window interruption in minutes
                <input
                  type="text"
                  inputMode="numeric"
                  value={minutes}
                  onChange={(e) => duration(e.target.value)}
                />
              </label>
              {windowHours != null &&
                Number.isSafeInteger(original.budget?.runners) && (
                  <p>
                    Single window removes{" "}
                    {(windowHours * original.budget.runners).toFixed(2)}{" "}
                    configured slot-hours of supply over {minutes} minutes.
                    Staged overlap assumes zero planned downtime while the original stays available.
                    {failed&&" Replacement failure prevents cutover. No bounded outage can be predicted after retiring the original."}
                    Staged replacement keeps
                    the original until a verified cutover. Actual downtime and
                    diverted demand remain unknown.
                  </p>
                )}
            </>
          )}
          <p>
            Model one additional runner per checked pool, in list order. This
            tests the destination budget alone. Group, workflow, host and
            storage checks remain independent.
          </p>
          <p>
            The fallback comparison excludes the candidate
            {original ? " and original" : ""}. It uses the first existing host
            in display order with matching pool and group bindings and enough
            remaining budget. Both scenarios ignore pauses, health and shared
            ceilings. Neither confirms placement. Every existing charge stays on
            its recorded host.
          </p>
          {!model.rows.length && (
            <p>
              No matching route in this snapshot. Verify every retained charge
              independently.
            </p>
          )}
          {model.rows.map((r) => (
            <div key={r.id}>
              <label>
                <input
                  type="checkbox"
                  checked={r.selected}
                  onChange={(e) =>
                    stage(
                      e.target.checked
                        ? [...chosen, r.id]
                        : chosen.filter((id) => id !== r.id),
                    )
                  }
                />
                {r.repo || "Unmapped repository"} · {r.id} ·{" "}
                {r.size || "unknown size"}
              </label>
              <p>
                Pool-wide charges {r.charge ?? "unknown"} · other configured
                hosts {r.alternate.join(", ") || "none"} · preparation{" "}
                {r.preparations?.map((p) => p.state).join(", ") || "unobserved"}{" "}
                · {addition ? "candidate" : "original"} jobs{" "}
                {r.lanes
                  ?.map((l) => l.job_id + " (" + l.state + ")")
                  .join(", ") || "unobserved"}
              </p>
              <p>
                Fallback pool hosts · {r.peers.join(", ") || "none reported"}
                {r.selected &&
                  (r.backup
                    ? " · modeled on " + r.backup
                    : " · no confirmed budget fit with matching bindings")}
              </p>
              <p>
                {failed
                  ? addition
                    ? "Candidate withdrawn from simulation. Review fallback and reconcile candidate obligations."
                    : "Replacement unavailable. Defer cutover."
                  : !r.fit
                    ? "Fit unavailable"
                    : r.reserved
                      ? "Budget models one runner"
                      : r.fit.count
                        ? "Fits before staging"
                        : "No fit · " + r.fit.axes.join(", ")}{" "}
                ·{" "}
                {r.issues.join(" · ") ||
                  "Recheck eligibility and owner approval"}
              </p>
            </div>
          ))}
          <p>
            Remaining after modeled mix ·{" "}
            {failed ? "unavailable" : units(model.available)}.{" "}
            <a href="#scaling-limits">Refresh scaling limits</a> and{" "}
            <a href="#lifecycle">review authoritative drain blockers</a>.
          </p>
        </>
      )}
    </details>
  );
}

function SiteComparison({hosts,read,revision}){
  const [evidence,show]=useState(null);
  const active=React.useRef(null);
  React.useEffect(()=>()=>{active.current?.abort();active.current=null;},[]);
  async function compare(){
    if(!read||active.current)return;
    const op=new AbortController();
    active.current=op;
    const timer=setTimeout(()=>op.abort(),15000);
    show([]);
    const rows=await Promise.all(hosts.map(async host=>{
      try{
        const v=await read(host.id,{signal:op.signal});
        if(v?.host_id===host.id&&v.policy_revision===revision&&v.mode===host.mode&&!op.signal.aborted)
          return v.connected_enrollment??null;
      }catch{ /* A missing site read cannot validate a replacement. */ }
      return null;
    }));
    clearTimeout(timer);
    if(active.current===op){show(rows);active.current=null;}
  }
  return <section>
    <button type="button" disabled={!read||evidence?.length===0} onClick={compare}>Compare original enrollment evidence</button>
    {hosts.map((h,i)=>{
      const v=evidence?.[i];
      return <p key={h.id}>{h.id} · {v?
        <>Enrollment {v.id} · daemon public key digest <code>{v.daemon_spki_sha256}</code> · {v.storage_driver} / {v.storage_pool}</>:
        "Storage and daemon identity unverified. Check the original site receipt."}</p>;
    })}
    {evidence?.length===2&&evidence.every(Boolean)&&
      <p>{evidence[0].daemon_spki_sha256===evidence[1].daemon_spki_sha256?"Same daemon pin. Do not count these as independent hosts.":"Separate pins. Verify the physical hosts independently."}
        {evidence[0].storage_driver!==evidence[1].storage_driver&&" Different storage drivers require separate qualification."}</p>}
    <p>Enrollment alone cannot prove site approval. Retain the original until all candidate routes and storage controls have been independently verified.</p>
  </section>;
}

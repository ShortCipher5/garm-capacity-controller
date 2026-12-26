import React, {useEffect, useRef, useState} from "react";

function openSetup(event) {
  if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  const panel = document.getElementById("ssh-target-registration");
  if (panel instanceof HTMLDetailsElement) panel.open = true;
}

function LifecycleProgress({host, data, read, onManage}) {
  const [status, setStatus] = useState(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = useRef(null);
  const [follow, setFollow] = useState(false);
  useEffect(() => {
    if (!follow || !read) return;
    const timer = setInterval(() => {
      if (document.visibilityState === "visible" && !pending.current) check();
    }, 30000);
    return () => clearInterval(timer);
  }, [follow, read, host.id, data.policy_revision]);
  useEffect(() => () => {
    pending.current?.abort();
    pending.current = null;
  }, []);

  async function check() {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    const timer = setTimeout(() => controller.abort(), 10000);
    setBusy(true);
    setMessage("");
    setStatus(null);
    try {
      const view = await read(host.id, {signal: controller.signal});
      if (pending.current !== controller) return;
      if (controller.signal.aborted || view?.host_id !== host.id ||
          view.policy_revision !== data.policy_revision || view.mode !== host.mode ||
          ![view.groups, view.pools, view.activation_blockers].every(list =>
            Array.isArray(list) && list.every(value => typeof value === "string")) ||
          ![view.active_reservations, view.unknown_reservations].every(n => Number.isSafeInteger(n) && n >= 0)) {
        throw new Error();
      }
      setStatus(view);
    } catch {
      if (pending.current === controller) setMessage("Could not verify this server against the current policy. Refresh the overview and check again before making changes.");
    } finally {
      clearTimeout(timer);
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  }

  function policy(action, label) {
    if (!data.management_enabled && !data.fleet_policy_generation) return <span>{label} (management unavailable)</span>;
    return <a href="#management" onClick={event => {
      if (!event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey) onManage({host: host.id, action});
    }}>{label}</a>;
  }

  const current = status?.commissioning;
  const monitor = status?.monitor_adoption?.collector;
  const profile = status?.enrollment_review?.profile_id;
  const budget = host.budget;
  return <>
    <p><strong>{host.id}</strong> · {host.mode} · {host.new_claims_paused ? "New claims paused" : "Check current admission before placing work"}</p>
    {read && <button type="button" className="quiet" disabled={busy} onClick={check}>
      {busy ? "Checking lifecycle…" : "Check enrollment and lifecycle"}
    </button>}
    {read && <label><input type="checkbox" checked={follow} onChange={e => {
      setFollow(e.target.checked);
      if (e.target.checked) check();
    }}/> Follow receipts and readiness every 30 seconds while visible</label>}
    {current && <section aria-label="Commissioning evidence" aria-live="polite">
      <strong>{current.stage}</strong> · {current.next}
      <p>Checked {current.checked_at} · Last host observation {status.observed_at}</p>
      {current.blockers?.length > 1 && <ul>{current.blockers.slice(1).map(b => <li key={b}>{b}</li>)}</ul>}
      {current.policy_sha256 && <details>
        <summary>{current.quota_at_ms ? "Matching CPU readback" : "CPU readback required"}</summary>
        <p>Host custodian · Compare the effective policy digest <code>{current.policy_sha256}</code> with the signed host report.
        Verify the current boot, dedicated capsule slice inodes and pool IDs. Recheck after any reboot or replacement.</p>
        {current.quota_at_ms && <p>Sample {new Date(current.quota_at_ms).toLocaleString()}</p>}
        {current.uncovered_dir_pools?.length > 0 && <p>Without verified DIR coverage · {current.uncovered_dir_pools.join(", ")}</p>}
      </details>}
      <details><summary>Enrollment and remaining obligations</summary>
        <p>Discovery receipt · {status.enrollment_review?.id || "Unavailable"} · Storage · {status.connected_enrollment?.storage_driver || "Unverified"}</p>
        <p>Inventory records · {status.inventory_count ?? "Unknown"} · Unused grants · {status.unused_grants ?? "Unknown"}</p>
        {status.decommission_blockers?.map(b => <p key={b}>{b}</p>)}
      </details>
    </section>}
    {message && <p role="alert">{message}</p>}
    {status && <p role="status">Lifecycle checked for {host.id} at this policy revision. Recheck after changes.</p>}
    <ol>
      <li><strong>Enrollment and monitoring</strong> · {!status ? "Check the original receipt and monitor adoption before enrolling again." :
        <>{typeof profile === "string" ? <>Enrollment profile <code>{profile}</code></> : "Original discovery profile unavailable"} · {typeof monitor === "string" && monitor ? <>Adopted collector <code>{monitor}</code></> : "Monitor adoption unverified. Ask the administrator to verify commissioning for this enrollment."}</>}
        {" "}<a href={"#server-" + encodeURIComponent(host.id)}>Review observations</a>. {host.backend_binding_status !== "bound_observation" || !host.observation_fresh || !host.last_observed_healthy
          ? "Verify the backend binding and obtain a fresh healthy observation." : "Healthy backend observation at snapshot."}</li>
      <li><strong>Resource policy</strong> · {budget.cpu_millis} millicores · {budget.ram_mib} MiB RAM · {budget.disk_mib ? budget.disk_mib + " MiB disk ceiling" : "No disk ceiling"} · {budget.runners} runner slots.
        {" "}{policy("host_headroom", "Review reserves")} · {policy("host_budget", "Review host budget")} · {policy("host_fair_use", "Review shared CPU policy")}</li>
      <li><strong>Assignment</strong> · {status ? <>Groups {status.groups.join(", ") || "none recorded"} · Pools {status.pools.join(", ") || "none recorded"}. </> : "Check recorded groups and pools. "}
        {data.fleet_policy_generation && <><a href="#garm-management">Review commissioned pools</a> · </>}
        <a href="#broker-policy">Review group membership and limits</a></li>
      <li><strong>Activation</strong> · {status?.activation_blockers.length ? status.activation_blockers.join(" ") : "Verify reconciliation and current placement prerequisites before enabling."}
        {" "}{policy("host_mode", "Review server lifecycle")}. A mode change cannot guarantee placement.</li>
      <li><strong>Maintenance</strong> · {status && <>{status.active_reservations} active reservations · {status.unknown_reservations} unknown or failed. </>}
        Pause claims and request drain before retirement. Idle runners may still accept jobs. <a href="#lifecycle">Check retirement evidence</a> and keep unresolved resources charged.</li>
    </ol>
  </>;
}

export function ServerProgress({data, hosts, selected, onSelect, read, onManage}) {
  const host = hosts.find(item => item.id === selected);
  return <section id="server-progress" aria-label="Server setup progress" className="card management">
    <h3>Server setup progress</h3>
    {!data.fleet_console && <a className="button" href="#ssh-target-registration" onClick={openSetup}>Add server</a>}
    {!data.fleet_console && <p><a href="#ssh-target-registration" onClick={openSetup}>Inspect or prepare a pinned host</a> ·{" "}
      <a href="#server-discovery">Discover a connector and enroll paused</a>. After an interruption, verify the original setup receipt before repeating any change.</p>}
    {hosts.length > 0 && <label>Review enrolled server
      <select value={host?.id || ""} onChange={event => onSelect(event.target.value)}>
        <option value="">Choose a ledger host</option>
        {hosts.map(item => <option key={item.id} value={item.id}>{item.id}</option>)}
      </select>
    </label>}
    {selected && !host && <p role="status">Refresh the overview to check for {selected}. Its absence here cannot confirm removal or a failed enrollment.</p>}
    {host && <LifecycleProgress key={JSON.stringify([host.id, host.mode, data.policy_revision, data.epoch, data.observed_at])}
      host={host} data={data} read={read} onManage={onManage}/>}
  </section>;
}

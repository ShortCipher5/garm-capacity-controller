import React, { useEffect, useState } from "react";
import { stockApplyDiagnosticsUnavailable, stockApplyMessages } from "./stock-apply-view.js";

// Read-only operator surface for the durable stock-apply controller state.
// Every command renders disabled with its server-supplied reason; nothing
// here changes Garm settings or implies a production permission grant. When a
// read-only source is provided, the panel renders that authenticated snapshot;
// an absent source or a failed read keeps the explicit unavailable rendering.
export function StockApplyControllerView({ read, view = stockApplyDiagnosticsUnavailable() } = {}) {
  const [snapshot, setSnapshot] = useState(null);
  const [unavailable, setUnavailable] = useState(false);
  useEffect(() => {
    if (!read) return undefined;
    const controller = new AbortController();
    let cancelled = false;
    (async () => {
      try {
        const next = await read({ signal: controller.signal });
        if (!cancelled) setSnapshot(next);
      } catch {
        if (!cancelled) setUnavailable(true);
      }
    })();
    return () => { cancelled = true; controller.abort(); };
  }, [read]);
  const current = snapshot ?? (unavailable ? stockApplyDiagnosticsUnavailable() : view);
  const messages = stockApplyMessages(current);
  return <section className="card stock-apply" aria-label="Stock settings apply controller state">
    <h3>Stock settings apply (controller state)</h3>
    <p><strong>{messages.state}</strong></p>
    {messages.reason && !["view_unavailable", "status_source_unavailable"].includes(messages.reason) && <p>Reason: <code>{messages.reason}</code></p>}
    <p>{messages.charged}</p>
    {messages.drift && <p className="drain-warning" role="alert">{messages.drift}</p>}
    {current.operation && <p>Recorded operation <code>{current.operation.operation_id}</code>: {current.operation.direction} pool <code>{current.operation.pool_id}</code> maximum from {current.operation.observed} to {current.operation.suggested} (durable state: <code>{current.operation.state}</code>).</p>}
    {messages.refusals.length > 0 && <ul>{messages.refusals.map((line, index) => <li key={index}>{line}</li>)}</ul>}
    <dl>
      <dt>Local admission pause</dt><dd>{messages.localPause}</dd>
      <dt>Managed listener drain</dt><dd>Not observed by this view. Existing idle runners can still accept jobs.</dd>
      <dt>Exact upstream operation outcome</dt><dd>{messages.upstream}</dd>
      <dt>Observed pool settings</dt><dd>{messages.settings}</dd>
    </dl>
    <h4>Pause and resume</h4>
    <p>{messages.resumeLift}</p>
    <p>{messages.resumeReady}</p>
    {current.paused !== null && <><h4>Operator commands</h4>
    <ul>
      {current.actions.map(action => <li key={action.action}>
        <button type="button" disabled title={action.reason || "disabled"}>{action.action.replaceAll("_", " ")}</button>
        <span> disabled{action.reason ? `: ${action.reason.replaceAll("_", " ")}` : ""}</span>
      </li>)}
    </ul></>}
    <p>Nothing on this panel changes Garm settings, fences another writer, or grants production permission. Maintenance pause and resume are controller-local controls; an interrupted or unknown operation stays blocked and charged until an independently authoritative outcome is proven.</p>
  </section>;
}

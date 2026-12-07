import React, { useRef, useState } from "react";
import { pauseRepositoryClaims, unlinkRepository, removeGarmRepository } from "./garm-client.js";

// RepositoryLifecyclePanel clearly separates three distinct repository operations:
// 1. Pause/drain controller claims (sets repo & pool caps/warm-idle to 0).
// 2. Unlink from controller policy only (preserves audit, leaves GARM & GitHub untouched).
// 3. Remove upstream GARM registration (compatible backend only; fails closed 501 on stock GARM v0.2.2; never deletes GitHub repo).
export function RepositoryLifecyclePanel({ repositories = [], readLifecycle, initialView = null }) {
  const [selectedID, setSelectedID] = useState(initialView?.repository_id || repositories[0]?.id || "");
  const [view, setView] = useState(initialView);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [confirmAction, setConfirmAction] = useState(null); // "pause" | "unlink" | "remove"
  const [reason, setReason] = useState("");
  const tokenRef = useRef(null);

  const repoID = selectedID || repositories[0]?.id || "";

  async function inspect(id = repoID) {
    if (!id || typeof readLifecycle !== "function") return;
    setBusy(true);
    setMessage("");
    setConfirmAction(null);
    try {
      const next = await readLifecycle(id);
      setView(next);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Repository lifecycle unavailable.");
    } finally {
      setBusy(false);
    }
  }

  async function execute(event) {
    event.preventDefault();
    if (!view || !confirmAction || busy) return;
    const token = tokenRef.current?.value || "";
    if (tokenRef.current) tokenRef.current.value = "";
    const trimmed = reason.trim();
    if (!trimmed) {
      setMessage("An audit reason is required.");
      return;
    }
    setBusy(true);
    setMessage("");
    try {
      if (confirmAction === "pause") {
        await pauseRepositoryClaims(token, { revision: view.policy_revision, repository_id: view.repository_id, reason: trimmed });
        setMessage("Repository controller claims paused (caps and warm-idle set to 0). Active runners remain charged until reconciled.");
      } else if (confirmAction === "unlink") {
        await unlinkRepository(token, { revision: view.policy_revision, repository_id: view.repository_id, reason: trimmed });
        setMessage("Repository unlinked from controller policy. Audit history preserved; GARM registration and GitHub repository were not touched.");
      } else if (confirmAction === "remove") {
        await removeGarmRepository(token, { request_id: crypto.randomUUID(), repository_id: view.repository_id, reason: trimmed });
        setMessage("Upstream GARM repository registration removed via compatible origin protocol. GitHub repository was not deleted.");
      }
      setConfirmAction(null);
      setReason("");
      if (typeof readLifecycle === "function") {
        const refreshed = await readLifecycle(view.repository_id);
        setView(refreshed);
      }
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "Operation failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="repository-lifecycle" aria-label="Repository lifecycle and safe removal">
      <h3>Repository lifecycle: pause, controller unlink, and GARM removal</h3>
      <p className="muted">
        Controller unlink and upstream GARM registration removal are separate explicit actions. The controller never deletes GitHub repositories.
      </p>
      {repositories.length > 0 && (
        <div className="lifecycle-controls">
          <label>
            Repository
            <select value={repoID} onChange={(e) => { setSelectedID(e.target.value); setView(null); setConfirmAction(null); }}>
              {repositories.map((repo) => (
                <option key={repo.id} value={repo.id}>
                  {repo.owner ? `${repo.owner}/${repo.name}` : repo.id}
                </option>
              ))}
            </select>
          </label>
          <button type="button" className="quiet" disabled={busy || !repoID} onClick={() => inspect(repoID)}>
            {busy ? "Checking…" : "Inspect repository lifecycle"}
          </button>
        </div>
      )}

      {view && (
        <div className="repository-lifecycle-details">
          <dl>
            <dt>Repository UUID</dt><dd><code>{view.repository_id}</code></dd>
            {view.upstream_owner && <><dt>Upstream GARM repo</dt><dd><code>{view.upstream_owner}/{view.upstream_name}</code> ({view.upstream_enabled_pool_count} enabled upstream pool(s))</dd></>}
            <dt>Controller policy link</dt><dd>{view.in_broker_policy ? `Linked (max_runners=${view.max_runners}, ${view.pools.length} pool(s), claims ${view.claims_paused ? "paused" : "active"})` : "Not linked in controller policy"}</dd>
            <dt>Active charges &amp; inventory</dt><dd>{view.active_reservations} active reservation(s), {view.unknown_reservations} unknown/failed, {view.inventory_count} live inventory item(s)</dd>
            <dt>Server group references</dt><dd>{view.groups.length > 0 ? <code>{view.groups.join(", ")}</code> : "None"}</dd>
            <dt>GitHub repository safety</dt><dd>GitHub repositories are never deleted by this controller.</dd>
          </dl>

          {view.in_broker_policy && !view.claims_paused && (
            <button type="button" className="quiet" disabled={busy} onClick={() => setConfirmAction("pause")}>
              Pause / drain controller claims
            </button>
          )}

          {view.in_broker_policy && (
            <div>
              <p>{view.unlink_notice}</p>
              {view.unlink_blockers?.length > 0 ? (
                <div>
                  <p>Controller unlink is blocked:</p>
                  <ul>{view.unlink_blockers.map((b) => <li key={b}>{b}</li>)}</ul>
                </div>
              ) : (
                <button type="button" className="quiet" disabled={busy} onClick={() => setConfirmAction("unlink")}>
                  Unlink repository from controller
                </button>
              )}
            </div>
          )}

          <div aria-label="Upstream GARM registration removal">
            <h4>Upstream GARM registration removal (separate from controller unlink)</h4>
            <p>{view.garm_removal_guidance}</p>
            {view.garm_removal_supported ? (
              <button type="button" className="quiet" disabled={busy || view.in_broker_policy} onClick={() => setConfirmAction("remove")}>
                {view.in_broker_policy ? "Unlink from controller before removing GARM registration" : "Remove upstream GARM registration"}
              </button>
            ) : (
              <p className="drain-warning">
                Stock GARM v0.2.2 manual administration required: automatic GARM repository registration removal is unavailable without a compatible origin endpoint.
              </p>
            )}
          </div>

          {confirmAction && (
            <form onSubmit={execute} aria-label="Confirm repository lifecycle action">
              <h4>
                {confirmAction === "pause"
                  ? "Confirm pause / drain controller claims"
                  : confirmAction === "unlink"
                    ? "Confirm controller-only unlink (GARM & GitHub untouched)"
                    : "Confirm upstream GARM registration removal (GitHub repository untouched)"}
              </h4>
              <label>
                Audit reason
                <input value={reason} onChange={(e) => setReason(e.target.value)} maxLength="256" required placeholder="No credentials or sensitive data" />
              </label>
              <label>
                Management write token
                <input ref={tokenRef} type="password" autoComplete="off" spellCheck={false} required disabled={busy} />
              </label>
              <button type="submit" className="primary" disabled={busy}>
                {busy ? "Applying…" : "Apply reviewed action"}
              </button>
              <button type="button" className="quiet" disabled={busy} onClick={() => setConfirmAction(null)}>
                Cancel
              </button>
            </form>
          )}
        </div>
      )}
      {message && <p role="status">{message}</p>}
    </section>
  );
}

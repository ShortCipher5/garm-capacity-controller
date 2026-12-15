import React, { useEffect, useRef, useState } from "react";
import { withdrawalReview } from "./withdrawal.js";

export function WithdrawalReadback({ kind, id, revision, read, snapshot }) {
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const active = useRef(null);
  useEffect(() => {
    setResult(null);
    setBusy(false);
    return () => {
      active.current?.abort();
      active.current = null;
    };
  }, [snapshot, revision, id]);
  async function check() {
    const op = new AbortController();
    active.current = op;
    setBusy(true);
    setResult(null);
    const timer = setTimeout(() => op.abort(), 15000);
    try {
      const view = await read(id, { signal: op.signal });
      if (op === active.current)
        setResult({
          snapshot,
          revision,
          ...withdrawalReview(kind, id, revision, view),
        });
    } catch {
      if (op === active.current) setResult({ snapshot, revision, error: true });
    } finally {
      clearTimeout(timer);
      if (op === active.current) {
        active.current = null;
        setBusy(false);
      }
    }
  }
  const row =
    result?.snapshot === snapshot && result?.revision === revision
      ? result
      : null;
  return (
    <article className="withdrawal-read">
      <strong>
        {kind === "repository" ? "Repository" : "Server"} · {id}
      </strong>{" "}
      <button
        type="button"
        className="quiet"
        disabled={busy || !read || revision == null}
        onClick={check}
      >
        {busy ? "Checking…" : "Check withdrawal obligations"}
      </button>
      <div role="status">
        {revision == null || !read ? (
          <p>
            Read current policy and lifecycle permissions before continuing.
          </p>
        ) : row?.error ? (
          <p>
            Readback unavailable or policy changed. Refresh the fleet and verify
            this identity. Keep the withdrawal open.
          </p>
        ) : (
          row && (
            <>
              <p>
                {row.stage} · {row.native}
              </p>
              <small>
                {row.counts.map(([label, n]) => label + " " + n).join(" · ")}
              </small>
              {row.blockers.map((b, i) => (
                <p key={i}>{b.replaceAll("_", " ")}</p>
              ))}
              <a href={kind === "repository" ? "#garm-management" : "#servers"}>
                Review authorized lifecycle actions
              </a>
            </>
          )
        )}
      </div>
    </article>
  );
}

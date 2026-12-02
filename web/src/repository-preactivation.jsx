import React, {useEffect, useRef, useState} from "react";

export function RepositoryPreactivationPanel({read}) {
  const [result, setResult] = useState(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const inFlight = useRef(null);
  useEffect(() => () => { inFlight.current?.abort(); inFlight.current = null; }, []);
  async function review() {
    if (inFlight.current) return;
    const controller = new AbortController();
    inFlight.current = controller;
    setResult(null);
    setMessage("");
    setBusy(true);
    try {
      const next = await read({signal:controller.signal});
      if (inFlight.current === controller && !controller.signal.aborted) setResult(next);
    } catch {
      if (inFlight.current === controller && !controller.signal.aborted) {
        setMessage("The configured registration and disabled pool could not be checked. No changes were made.");
      }
    } finally {
      if (inFlight.current === controller) { inFlight.current = null; setBusy(false); }
    }
  }
  return <section aria-label="Repository preactivation review">
    <h3>Repository preactivation</h3>
    <p>Review the original registration acknowledgement and the exact configured disabled pool. This check cannot link a repository, change its pool, or authorize activation.</p>
    <button className="quiet" type="button" disabled={busy} onClick={review}>{busy ? "Checking…" : "Review configured repository and pool"}</button>
    {message && <p role="alert" className="error">{message}</p>}
    {result && <p role="status">The original registration was acknowledged and the exact pool was observed disabled at <time dateTime={result.pool_observed_at}>{new Date(result.pool_observed_at).toLocaleString()}</time>. This is a point-in-time observation. Activation is not authorized.</p>}
  </section>;
}

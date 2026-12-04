import React, {useEffect, useRef, useState} from "react";

export function DisabledPoolStagePanel({read}) {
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
      const next = await read({signal: controller.signal});
      if (inFlight.current === controller && !controller.signal.aborted) setResult(next);
    } catch {
      if (inFlight.current === controller && !controller.signal.aborted) {
        setMessage("The configured disabled-pool stage could not be checked. No changes were made.");
      }
    } finally {
      if (inFlight.current === controller) { inFlight.current = null; setBusy(false); }
    }
  }
  return <section aria-label="Configured disabled-pool stage">
    <h3>Configured disabled-pool stage</h3>
    <p>This checks an already recorded pool. It cannot confirm a GitHub registration, change settings, or authorize activation.</p>
    <button className="quiet" type="button" disabled={busy} onClick={review}>{busy ? "Checking…" : "Check configured disabled pool"}</button>
    {message && <p role="alert" className="error">{message}</p>}
    {result && <p role="status">The configured pool was observed disabled at <time dateTime={result.observed_at}>{new Date(result.observed_at).toLocaleString()}</time>. This is a point-in-time observation. Activation is not authorized.</p>}
  </section>;
}

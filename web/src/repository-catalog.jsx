import React, { useEffect, useRef, useState } from "react";

export function RepositoryCatalog({ read }) {
  const [rows, setRows] = useState(null);
  const [selected, setSelected] = useState("");
  const [review, setReview] = useState(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const running = useRef(null);
  useEffect(() => () => {
    running.current?.abort();
    running.current = null;
  }, []);

  async function request(id) {
    if (running.current) return;
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setFailed(false);
    setReview(null);
    if (id === undefined) {
      setRows(null);
      setSelected("");
    }
    try {
      const result = await read({id, signal: controller.signal});
      if (running.current !== controller || controller.signal.aborted) return;
      if (id === undefined) setRows(result.repositories);
      else setReview(result);
    } catch {
      if (running.current === controller && !controller.signal.aborted) setFailed(true);
    } finally {
      if (running.current === controller) {
        running.current = null;
        setBusy(false);
      }
    }
  }

  return <section id="github-repository-catalog" className="card management" aria-busy={busy}>
    <h2>GitHub repository catalog</h2>
    <p className="muted">Read-only view of repositories selected for the configured GitHub App. Registration is unavailable. This view cannot link repositories, change pools or enable scaling.</p>
    <button type="button" className="secondary" disabled={busy} onClick={() => void request(undefined)}>
      {rows === null ? "Load repository catalog" : "Refresh repository catalog"}
    </button>
    {failed && <p role="alert">GitHub repository information is unavailable. No changes were made.</p>}
    {rows?.length === 0 && <p role="status">No repositories were observed in the configured installation.</p>}
    {rows?.length > 0 && <>
      <p role="status">{rows.length} repositories observed. Review reads the selected repository again.</p>
      <label htmlFor="github-repository-candidate">Repository</label>
      <select id="github-repository-candidate" value={selected} disabled={busy} onChange={(event) => {
        setSelected(event.target.value);
        setReview(null);
        setFailed(false);
      }}>
        <option value="">Select a repository</option>
        {rows.map((row) => <option key={row.id} value={row.id}>{row.owner}/{row.name}</option>)}
      </select>
      <button type="button" className="secondary" disabled={busy || !selected} onClick={() => void request(selected)}>
        Review repository
      </button>
    </>}
    {review && <div role="status">
      <strong>{review.repository.owner}/{review.repository.name}</strong>
      <p>Repository ID: {review.repository.id}. Archived: {review.archived ? "Yes" : "No"}. Disabled: {review.disabled ? "Yes" : "No"}.</p>
    </div>}
  </section>;
}

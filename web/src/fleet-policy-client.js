// Active writer edits use its enrolled operator client certificate as well as
// the explicit one-use management token. Credentials stay on this origin.
export async function saveFleetChange(token, generation, change, { signal, operationId, fetcher = globalThis.fetch } = {}) {
  if (!/^[0-9a-f]{64}$/.test(token) || !Number.isSafeInteger(generation) || generation < 1)
    throw new Error("Refresh the writer generation and enter the separate management token.");
  const operation = operationId ?? Array.from(crypto.getRandomValues(new Uint8Array(32)), byte => byte.toString(16).padStart(2, "0")).join("");
  if (!/^[a-f0-9]{64}$/.test(operation)) throw new Error("Invalid original operation ID.");
  function uncertain(message) {
    const error = new Error(message);
    error.operationId = operation;
    return error;
  }
  const response = await fetcher("/admin/api/v1/fleet-policy", {
    method: "POST", signal, mode: "same-origin", credentials: "same-origin", redirect: "error", cache: "no-store",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ generation, operation_id: operation, ...change }),
  }).catch(() => { throw uncertain("Outcome unknown. Reload the saved settings before another edit."); });
  if (response.status === 401 || response.status === 403) throw new Error("The writer requires its management token and the enrolled operator client certificate.");
  if (response.status === 409) throw new Error("The writer or saved policy changed. Reload and review the current revision.");
  if (response.status === 422) throw new Error("Change refused. Check commissioned membership, size limits and retained charges.");
  if (!response.ok) throw uncertain("Save outcome unavailable. Refresh settings and audit history.");
  const receipt = await response.json().catch(() => { throw uncertain("Unreadable writer receipt. Inspect the original operation."); });
  if (receipt.operation_id !== operation || receipt.generation !== generation ||
      !Number.isSafeInteger(receipt.audit_sequence) || receipt.audit_sequence <= 0 || typeof receipt.replayed !== "boolean")
    throw uncertain("The writer receipt did not match this edit. Refresh the policy and audit history.");
  return receipt;
}

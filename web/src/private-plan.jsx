import React, { useState, useRef } from "react";
// The key never leaves this component and is not persisted. Only explicit
// operator intent is resumable. Receipts, configuration and approvals are not.
const encoder = new TextEncoder();
const array = (b) => Array.from(new Uint8Array(b));
async function keyFor(secret, salt) {
  const raw = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", iterations: 600000, salt },
    raw,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}
export function PrivatePlan({ kind, selection, onResume, disabled = false }) {
  const [message, tell] = useState(""),
    [busy, set] = useState(false);
  const password = useRef(null);
  const slot = "fleet.local.v1." + kind;
  React.useEffect(() => {
    // Expiry also applies when the operator never tries another unlock.
    let timer;
    function expire(){
      clearTimeout(timer);
      try {
        const record = JSON.parse(localStorage.getItem(slot) || "null");
        if (!record || !Number.isSafeInteger(record.expires)) return;
        const left = record.expires - Date.now();
        if (left <= 0) localStorage.removeItem(slot);
        else timer = setTimeout(expire, Math.min(left, 7 * 86400000));
      } catch { /* A disabled storage API cannot be used for recovery. */ }
    }
    expire();
    window.addEventListener("storage", expire);
    window.addEventListener("fleet-plan-saved", expire);
    return () => {
      clearTimeout(timer);
      window.removeEventListener("storage",expire);
      window.removeEventListener("fleet-plan-saved",expire);
    };
  },[slot]);
  async function work(action) {
    const name = slot,
      secret = password.current.value;
    password.current.value = "";
    set(true);
    try {
      if (action === "discard") {
        localStorage.removeItem(name);
        tell("Saved plan removed from this browser.");
        return;
      }
      if (secret.length < 12) {
        tell("Use a private passphrase of at least 12 characters.");
        return;
      }
      const additionalData = encoder.encode(location.origin + "/" + name);
      if (action === "save") {
        const salt = crypto.getRandomValues(new Uint8Array(16)),
          iv = crypto.getRandomValues(new Uint8Array(12));
        const key = await keyFor(secret, salt);
        const expires = Date.now() + 7 * 86400000;
        const payload = await crypto.subtle.encrypt(
          { name: "AES-GCM", iv, additionalData },
          key,
          encoder.encode(JSON.stringify({ selection, expires })),
        );
        localStorage.setItem(
          name,
          JSON.stringify({
            salt: array(salt),
            iv: array(iv),
            payload: array(payload),
            expires,
          }),
        );
        window.dispatchEvent(new Event("fleet-plan-saved"));
        tell(
          "Encrypted on this browser for seven days. Credentials and reviews excluded.",
        );
      } else {
        const record = JSON.parse(localStorage.getItem(name) || "null");
        if (!record) {
          tell("No saved plan here.");
          return;
        }
        const key = await keyFor(secret, new Uint8Array(record.salt));
        const raw = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: new Uint8Array(record.iv), additionalData },
          key,
          new Uint8Array(record.payload),
        );
        const value = JSON.parse(new TextDecoder().decode(raw));
        if (Date.now() >= value.expires) {
          localStorage.removeItem(name);
          tell("Expired plan discarded.");
          return;
        }
        tell(await onResume(value.selection));
      }
    } catch {
      tell(
        "Cannot open or save this plan. Verify access, browser storage and passphrase.",
      );
    } finally {
      set(false);
    }
  }
  return (
    <details className="private-plan">
      <summary>Save or resume {kind} plan</summary>
      <p>
        One encrypted plan per browser and console. Saving replaces the previous
        plan. Use a separate passphrase. Resume checks current access and grants
        no authority.
      </p>
      <label>
        Plan passphrase
        <input ref={password} autoComplete="new-password" type="password" />
      </label>
      <button
        type="button"
        disabled={busy || disabled || !selection?.length}
        onClick={() => work("save")}
      >
        Save private plan
      </button>
      <button
        type="button"
        disabled={busy || disabled}
        onClick={() => work("resume")}
      >
        Resume private plan
      </button>
      <button type="button" disabled={busy} onClick={() => work("discard")}>
        Discard saved plan
      </button>
      <p role="status">{message}</p>
    </details>
  );
}

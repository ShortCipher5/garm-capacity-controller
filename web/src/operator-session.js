// Credentials stay inside this page. No session information goes to storage,
// links, cross-tab messages, the service worker cache, or another origin.
export async function startOperatorSession(render) {
  const send = window.fetch.bind(window);
  const path = "/admin/session";
  const options = /** @type {RequestInit} */ ({
    cache: "no-store", mode: "same-origin", credentials: "same-origin",
    redirect: "error", referrerPolicy: "same-origin",
  });
  const root = document.getElementById("root");
  const info = await send(path, options);
  if (info.status === 404 || info.status === 405 || info.headers.get("X-Operator-Session") !== "required") {
    // Unconfigured consoles serve their ordinary routes. Configured listeners
    // independently require a grant on every API call.
    if (info.headers.get("X-Operator-Session") === "ended") throw Error();
    render();
    return;
  }
  const grant = await info.json();
  if (!info.ok || !grant.operator || !Number.isFinite(Date.parse(grant.until))) throw Error();
  const channel = new BroadcastChannel("capacity-operator-signout");
  const title = document.createElement("h1");
  const detail = document.createElement("p");
  const button = document.createElement("button");
  title.textContent = "Review certificate sign-in";
  detail.textContent = grant.operator + " · " + grant.role + " · expires " +
    new Date(grant.until).toLocaleString() + ". Your usual role credentials still apply.";
  button.textContent = "Sign in with this certificate";
  root.replaceChildren(title, detail, button);
  let key = "", ended = false;
  function control(action) {
    return send(path, { ...options, method: "POST", keepalive: action === "logout",
      headers: { "X-Operator-Action": action, ...(key ? {"X-Operator-Session": key} : {}) } });
  }
  function end(broadcast = false) {
    if (ended) return;
    ended = true;
    if (broadcast) {
      channel.postMessage("logout");
      void control("logout").catch(() => {});
    }
    key = "";
    document.body.replaceChildren("Operator session ended. Reload to sign in.");
    window.location.reload();
  }
  channel.onmessage = event => { if (event.data === "logout") end(); };
  button.onclick = async () => {
    button.disabled = true;
    try {
      const response = await control("start");
      if (!response.ok) throw Error();
      key = (await response.json()).session;
      if (!key || ended) throw Error();
      window.fetch = async (input, init) => {
        const request = new Request(input, init);
        const url = new URL(request.url);
        if (url.origin !== location.origin || !url.pathname.startsWith("/admin/api/")) return send(request);
        if (ended || !key) throw Error("Session ended");
        request.headers.set("X-Operator-Session", key);
        const result = await send(request, { credentials: "same-origin", mode: "same-origin", redirect: "error", referrerPolicy: "same-origin" });
        if (result.headers.get("X-Operator-Session") === "ended") end();
        return result;
      };
      let last = Date.now();
      async function check(action) {
        if (ended) return;
        try { if (!(await control(action)).ok) end(); } catch { end(); }
      }
      function activity(event) {
        if (!event.isTrusted || Date.now() - last < 10000) return;
        last = Date.now();
        void check("activity");
      }
      window.addEventListener("pointerdown", activity);
      window.addEventListener("keydown", activity);
      window.addEventListener("pageshow", event => { if (event.persisted) end(); });
      window.setInterval(() => void check("status"), 5000);
      const logout = document.createElement("button");
      logout.textContent = "Sign out all tabs · " + grant.operator;
      logout.onclick = () => end(true);
      document.body.prepend(logout);
      root.replaceChildren();
      render();
    } catch {
      root.replaceChildren("Sign-in unavailable. Reload to review current access.");
    }
  };
}

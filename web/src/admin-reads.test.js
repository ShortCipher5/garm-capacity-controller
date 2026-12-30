import { test } from "node:test";
import assert from "node:assert/strict";
import { ReadSession, SessionEnded } from "./client.js";

const token = "a".repeat(64);
const listed = { profiles: [{ name: "small", cpu_millis: 2000, ram_mib: 4096, disk_mib: 0, created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z", estimates: [{ host: "host-a", estimate: 1 }] }] };
const overview = {
  mode: "experimental-ledger",
  management_enabled: false,
  policy_revision: "f".repeat(64),
  experimental_provisioning_enabled: false,
  admission_ready: false,
  epoch: 0,
  immutable_execution_plans: 0,
  legacy_unplanned_reservations: 0,
  legacy_source_preparations: 0,
  observed_at: "2026-01-01T00:00:00Z",
  global: { budget: { cpu_millis: 0, ram_mib: 0, runners: 0 }, allocated: { cpu_millis: 0, ram_mib: 0, runners: 0 } },
  hosts: [],
  pools: [],
  states: {},
  events: [],
};
const overviewResponse = () => ({ ok: true, status: 200, json: async () => structuredClone(overview) });
test("profilesSnapshot reads the embedded estimates with the read credential", async () => {
  const calls = [];
  const session = new ReadSession(async (url, options) => {
    calls.push([url, options]);
    if (url === "/admin/api/v1/overview") return overviewResponse();
    return { ok: true, status: 200, json: async () => listed };
  });
  await session.connect(token);
  assert.deepEqual(await session.profilesSnapshot(), listed);
  const [url, options] = calls[1];
  assert.equal(url, "/admin/api/v1/profiles");
  assert.equal(options.headers.Authorization, `Bearer ${token}`);
  assert.equal(options.credentials, "omit");
  assert.equal(options.redirect, "error");
  session.disconnect();
  await assert.rejects(session.profilesSnapshot(), SessionEnded);
});
test("profilesSnapshot failure never keeps a stale private profile view", async () => {
  let calls = 0;
  const session = new ReadSession(async (url) => {
    calls++;
    if (url === "/admin/api/v1/overview") return overviewResponse();
    return { status: 401, ok: false };
  });
  await session.connect(token);
  await assert.rejects(session.profilesSnapshot(), SessionEnded);
  await assert.rejects(session.profilesSnapshot(), SessionEnded);
  assert.equal(calls, 2);
});
test("usageHistory passes since and limit and fences late bodies", async () => {
  const calls = [];
  const session = new ReadSession(async (url, options) => {
    calls.push([url, options]);
    if (url.startsWith("/admin/api/v1/overview")) return overviewResponse();
    return { ok: true, status: 200, json: async () => [] };
  });
  await session.connect(token);
  assert.deepEqual(await session.usageHistory("host a", { since: "2026-01-01T00:00:00Z", limit: 12 }), []);
  assert.equal(calls[1][0], `/admin/api/v1/usage/${encodeURIComponent("host a")}?since=2026-01-01T00%3A00%3A00Z&limit=12`);
  assert.deepEqual(await session.usageHistory("host-a"), []);
  assert.equal(calls[2][0], "/admin/api/v1/usage/host-a");
  const pending = session.usageHistory("host-a");
  session.disconnect();
  await assert.rejects(pending, SessionEnded);
});
test("usageHistory sends explicit recent order only for callers that ask", async () => {
  const calls = [];
  const session = new ReadSession(async (url, options) => {
    if (url === "/admin/api/v1/overview") return overviewResponse();
    calls.push([url, options.method]);
    return { ok: true, status: 200, json: async () => [] };
  });
  await session.connect(token);
  assert.deepEqual(await session.usageHistory("host-a", { limit: 500, order: "recent" }), []);
  assert.deepEqual(await session.usageHistory("host-a"), []);
  assert.deepEqual(calls, [
    ["/admin/api/v1/usage/host-a?limit=500&order=recent", "GET"],
    ["/admin/api/v1/usage/host-a", "GET"],
  ]);
});

test("usageHistory maps unavailable history without fabricating samples", async () => {
  const session = new ReadSession(async (url) => {
    if (url.startsWith("/admin/api/v1/overview")) return overviewResponse();
    return { status: 503, ok: false };
  });
  await session.connect(token);
  await assert.rejects(session.usageHistory("host-a"), /could not be read/);
  const malformed = new ReadSession(async (url) => {
    if (url.startsWith("/admin/api/v1/overview")) return overviewResponse();
    return { ok: true, status: 200, json: async () => ({}) };
  });
  await malformed.connect(token);
  await assert.rejects(malformed.usageHistory("host-a"), /could not be read/);
});

test("usageHistory sends no request for a pre-aborted caller", async () => {
  let requests = 0;
  const session = new ReadSession(async (url) => {
    if (url === "/admin/api/v1/overview") return overviewResponse();
    requests++;
    return { ok: true, status: 200, json: async () => [] };
  });
  await session.connect(token);
  const caller = new AbortController();
  caller.abort();
  await assert.rejects(session.usageHistory("host-a", { signal: caller.signal }), SessionEnded);
  assert.equal(requests, 0);
});

for (const stop of ["caller abort", "disconnect"]) {
  test(`usageHistory discards a delayed body after ${stop}`, async () => {
    const started = Promise.withResolvers();
    const body = Promise.withResolvers();
    const sample = {host: "host-a", sampled_at: "2026-01-01T00:00:00Z", source: "guest-state-v2",
      cpu_used_millis: 100, ram_used_mib: 200, disk_used_mib: 300};
    const session = new ReadSession(async (url, options) => {
      if (url === "/admin/api/v1/overview") return overviewResponse();
      assert.equal(url, "/admin/api/v1/usage/host-a");
      return { ok: true, status: 200, json: () => { started.resolve(options.signal); return body.promise; } };
    });
    await session.connect(token);
    const caller = new AbortController();
    const pending = session.usageHistory("host-a", { signal: caller.signal });
    const transportSignal = await started.promise;
    if (stop === "disconnect") session.disconnect();
    else caller.abort();
    assert.equal(transportSignal.aborted, true);
    body.resolve([sample]);
    await assert.rejects(pending, SessionEnded);
  });
}

test("usageHistory rejects an otherwise valid response containing another host", async () => {
  const mine = {host: "host-a", sampled_at: "2026-01-01T00:00:00Z", source: "guest-state-v2",
    cpu_used_millis: 100, ram_used_mib: 200, disk_used_mib: 300};
  const other = {...mine, host: "host-b"};
  const session = new ReadSession(async (url) => {
    if (url === "/admin/api/v1/overview") return overviewResponse();
    if (url === "/admin/api/v1/usage/host-b") return {ok: true, status: 200, json: async () => [other]};
    assert.equal(url, "/admin/api/v1/usage/host-a");
    return {ok: true, status: 200, json: async () => [mine, other]};
  });
  await session.connect(token);
  const rejected = assert.rejects(session.usageHistory("host-a"), /could not be read/);
  assert.deepEqual(await session.usageHistory("host-b"), [other]);
  await rejected;
});

for (const phase of ["headers", "body"]) {
  test(`usageHistory reports a local timeout while waiting for ${phase} without ending the session`, async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const started = Promise.withResolvers();
    const caller = new AbortController();
    let requests = 0;
    const waitForAbort = (signal) => new Promise((_, reject) => {
      signal.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")), { once: true });
      started.resolve(signal);
    });
    const session = new ReadSession(async (url, { signal }) => {
      if (url === "/admin/api/v1/overview") return overviewResponse();
      if (url === "/admin/api/v1/usage/host-b") return { ok: true, status: 200, json: async () => [] };
      assert.equal(url, "/admin/api/v1/usage/host-a");
      requests++;
      return phase === "headers" ? waitForAbort(signal) : { ok: true, status: 200, json: () => waitForAbort(signal) };
    });
    await session.connect(token);
    const pending = session.usageHistory("host-a", { signal: caller.signal });
    const rejected = assert.rejects(pending, (error) => !(error instanceof SessionEnded) &&
      error.message === "Usage history read timed out. Refresh to retry.");
    const transport = await started.promise;
    t.mock.timers.tick(14_999);
    assert.equal(transport.aborted, false);
    assert.deepEqual(await session.usageHistory("host-b"), []);
    t.mock.timers.tick(1);
    await rejected;
    assert.equal(transport.aborted, true);
    assert.equal(caller.signal.aborted, false);
    assert.deepEqual(await session.usageHistory("host-b"), []);
    assert.equal(requests, 1);
    session.disconnect();
  });
}

for (const stop of ["caller abort", "disconnect"]) {
  test(`usageHistory stays silently cancelled after a deadline followed by ${stop}`, async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const started = Promise.withResolvers();
    const body = Promise.withResolvers();
    const session = new ReadSession(async (url, { signal }) => {
      if (url === "/admin/api/v1/overview") return overviewResponse();
      return { ok: true, status: 200, json: () => { started.resolve(signal); return body.promise; } };
    });
    await session.connect(token);
    const caller = new AbortController();
    const pending = session.usageHistory("host-a", { signal: caller.signal });
    const rejected = assert.rejects(pending, (error) => error instanceof SessionEnded && error.message === "");
    const transport = await started.promise;
    t.mock.timers.tick(15_000);
    assert.equal(transport.aborted, true);
    if (stop === "disconnect") session.disconnect();
    else caller.abort();
    body.resolve([]);
    await rejected;
  });
}

const catalogPath = "/admin/api/v1/github-repository-catalog";
const repoA = { id: "9223372036854775807", owner_id: "12", owner: "approved", name: "fixture" };
const catalogJSON = (data) => new Response(JSON.stringify(data), {headers: {"Content-Type": "application/json"}});
test("repository catalog is explicit, read only, and preserves exact decimal IDs", async () => {
  const calls = [];
  let visible = false;
  const session = new ReadSession(async (url, options) => {
    calls.push([url, options]);
    if (url === "/admin/api/v1/overview") return catalogJSON({...overview, repository_catalog_available: visible});
    if (url === catalogPath) return catalogJSON({registration_available:false, repositories:[repoA]});
    if (url === catalogPath + "/" + repoA.id) return catalogJSON({registration_available:false, repository:repoA, archived:false, disabled:true});
    assert.fail("unexpected route");
  });
  await session.connect(token);
  await assert.rejects(session.repositoryCatalogSnapshot(), SessionEnded);
  assert.equal(calls.length, 1);
  visible = true;
  await session.refresh();
  await assert.rejects(session.repositoryCatalogSnapshot({id: Number(repoA.id)}));
  await assert.rejects(session.repositoryCatalogSnapshot({id:"9223372036854775808"}));
  assert.equal(calls.length, 2);
  assert.deepEqual(await session.repositoryCatalogSnapshot(), {registration_available:false,repositories:[repoA]});
  assert.equal((await session.repositoryCatalogSnapshot({id:repoA.id})).repository.id, repoA.id);
  for (const [_, opts] of calls.slice(2)) {
    assert.equal(opts.method, "GET");
    assert.equal(opts.headers.Authorization, `Bearer ${token}`);
    assert.equal(opts.credentials, "omit");
    assert.equal(opts.redirect, "error");
    assert.equal(opts.cache, "no-store");
  }
});

test("repository catalog rejects mutation claims, wrong identity, and oversize responses", async () => {
  const cases = [
    [undefined, catalogJSON({registration_available:true, repositories:[repoA]})],
    [undefined, catalogJSON({registration_available:false, repositories:[{...repoA,token:"synthetic"}]})],
    [repoA.id, catalogJSON({registration_available:false, repository:{...repoA,id:"1"}, archived:false, disabled:false})],
    [undefined, new Response(" ".repeat(400 << 10), {headers: {"Content-Type": "application/json"}})],
  ];
  for (const [id, res] of cases) {
    const session = new ReadSession(async (url) => url === "/admin/api/v1/overview"
      ? catalogJSON({...overview, repository_catalog_available:true}) : res);
    await session.connect(token);
    await assert.rejects(session.repositoryCatalogSnapshot({id}), /Repository catalog unavailable/);
  }
});

test("repository catalog discards late requests when the authenticated scope is refreshed away", async () => {
  let visible = true, respond, inFlight;
  const session = new ReadSession(async (url, opts) => {
    if (url === "/admin/api/v1/overview") return catalogJSON({...overview, repository_catalog_available:visible});
    inFlight = opts.signal;
    return new Promise((resolve) => { respond = resolve; });
  });
  await session.connect(token);
  const read = session.repositoryCatalogSnapshot();
  const stale = assert.rejects(read, SessionEnded);
  visible = false;
  await session.refresh();
  assert.equal(inFlight.aborted, true);
  respond(catalogJSON({registration_available:false,repositories:[repoA]}));
  await stale;
  await assert.rejects(session.repositoryCatalogSnapshot(), SessionEnded);
});

test("shared history releases only the last subscriber and retires its flight immediately", async () => {
  const requests = [];
  const session = new ReadSession(async (url, options) => {
    if (url.endsWith("/overview")) return overviewResponse();
    const body = Promise.withResolvers();
    requests.push({signal: options.signal, body});
    return {ok: true, status: 200, json: () => body.promise};
  });
  await session.connect(token);
  const subscribe = () => {
    const c = new AbortController();
    const read = session.usageHistory("host-a", {signal:c.signal});
    return {c, read};
  };
  const a = subscribe(), b = subscribe();
  assert.equal(requests.length, 1);
  a.c.abort();
  assert.equal(requests[0].signal.aborted, false);
  b.c.abort();
  assert.equal(requests[0].signal.aborted, true);
  const replacement = subscribe();
  assert.equal(requests.length, 2);
  requests[0].body.resolve([]);
  requests[1].body.resolve([]);
  await Promise.all([a,b].map(s=>assert.rejects(s.read, SessionEnded)));
  assert.deepEqual(await replacement.read, []);
});

test("independent profile readers survive editor refresh but stop on disconnect", async () => {
  const calls = [];
  const session = new ReadSession(async (url, {signal}) => {
    if (url.endsWith("/overview")) return overviewResponse();
    return new Promise(resolve => calls.push({signal, finish: () => resolve({ok:true, json:async () => listed})}));
  });
  await session.connect(token);
  const mapping = session.profilesSnapshot({reader:"mapping"});
  const editor = session.profilesSnapshot();
  const refresh = session.profilesSnapshot();
  assert.deepEqual(calls.map(c => c.signal.aborted), [false, true, false]);
  calls[1].finish();
  await assert.rejects(editor, SessionEnded);
  calls[0].finish();
  assert.deepEqual(await mapping, listed);
  const expansion = session.profilesSnapshot({reader:"expansion"});
  session.disconnect();
  for (const [index, request] of [[2, refresh], [3, expansion]]) {
    assert.ok(calls[index].signal.aborted);
    calls[index].finish();
    await assert.rejects(request, SessionEnded);
  }
});

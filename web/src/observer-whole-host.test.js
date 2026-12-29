import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

test("actual observer dashboard distinguishes OS, unavailable pool, stale data and guests", async () => {
  const html=readFileSync(new URL("../../internal/observerview/dashboard.html",import.meta.url),"utf8");
  const js=readFileSync(new URL("../../internal/observerview/dashboard.js",import.meta.url),"utf8");
  const item=()=>({children:[],handlers:{},append(...v){this.children.push(...v)},replaceChildren(){this.children=[]},addEventListener(k,f){this.handlers[k]=f},click(){return this.handlers.click()}});
  const ids=Object.fromEntries([...html.matchAll(/ id="([^"]+)"/g)].map(m=>[m[1],item()]));
  const token="ab".repeat(32);
  ids.token.value=token;
  ids.auto.checked=true;
  const at=new Date().toISOString(), expires=new Date(Date.now()+90000).toISOString();let tick,requests=0;
  const doc={addEventListener(){},hidden:false,createElement:item,getElementById:id=>ids[id]};
  vm.runInNewContext(js,{AbortController, AbortSignal,performance,document:doc,setTimeout:()=>1,clearTimeout:()=>{},setInterval:(fn,ms)=>{assert.equal(ms,30000);tick=fn},fetch:async(path,opts)=>{
    requests++;assert.equal(path,"/admin/api/v1/observer");assert.equal(opts.headers.Authorization,"Bearer "+token);
    return {status:200,json:async()=>({mode:"observation_only",observed_at:at,hosts:[],whole_hosts:[
      {host:"host-a",status:"partial",last_observed_at:at,sample_expires_at:expires,sample:{cpu_idle_basis_points:0,available_ram_mib:40,ram_mib:80}},
      {host:"host-b",status:"stale",last_observed_at:at,sample:{available_ram_mib:999}},
    ]})}
  }});
  await ids.refresh.click();
  const rows=ids.headroom.children.map(n=>n.textContent);
  assert.match(rows[0],/CPU idle 0 %/);assert.match(rows[0],/RAM available 40 MiB of 80 MiB/);assert.match(rows[0],/\/ available unobserved/);assert.doesNotMatch(rows[0],/bytes available/);
  assert.match(rows[1],/stale/);assert.doesNotMatch(rows[1],/999/);assert.match(ids.hosts.children[0].textContent,/No Incus/);
  doc.hidden=true;tick();assert.equal(requests,1);doc.hidden=false;tick();assert.equal(requests,2);
});

test("raw Incus counters survive missing stock data, stay decimal and expire independently", async () => {
  const html = readFileSync(new URL("../../internal/observerview/dashboard.html", import.meta.url), "utf8");
  const js = readFileSync(new URL("../../internal/observerview/dashboard.js", import.meta.url), "utf8");
  const item = () => ({children: [], handlers: {}, append(...v){this.children.push(...v)},replaceChildren(){this.children=[]},addEventListener(k,f){this.handlers[k]=f},click(){return this.handlers.click()}});
  const ids = Object.fromEntries([...html.matchAll(/ id="([^"]+)"/g)].map(m => [m[1], item()]));
  ids.token.value = "ab".repeat(32);
  ids.auto.checked = false;
  const now = Date.now(), stamp = n => new Date(n).toISOString();
  const pool = {total_bytes:"9007199254740993",used_bytes:"0",observed_at:stamp(now - 2000),expires_at:stamp(now + 15000)};
  const row = (name, report) => ({source:name,pool:"observed-pool",status:"observed",sample:report});
  let requests = 0;
  const timers = [];
  vm.runInNewContext(js, { AbortController, AbortSignal,
    performance,
    document:{addEventListener(){},hidden:false,getElementById:id=>ids[id],createElement:item},
    setInterval:()=>{},clearTimeout:()=>{},setTimeout:(f,ms)=>{timers.push({f,ms});return 1},
    fetch:async()=> { requests++; return {status:503,json:async()=>({
      mode:"observation_only", observed_at:stamp(now), whole_hosts:[
        {host:"root-only",status:"partial",sample_expires_at:stamp(now+90000),sample:{root_available_mib:9090}}
      ], incus_reported_pools:[
        row("ok",pool), row("expired",{...pool,expires_at:stamp(now-500)}),
        row("bad",{...pool,used_bytes:"9007199254740994"}), row("number",{...pool,total_bytes:42})
      ]
    })}}
  });
  await ids.refresh.click();
  const rendered = ids["incus-pool-samples"].children;
  const poolTimers = timers.filter(t=>t.ms>0 && t.ms<=15000);
  assert.equal(requests,1);
  assert.equal(timers.length,2);
  assert.equal(poolTimers.length,1);
  assert.ok(rendered[0].textContent.includes("0 of " + BigInt(pool.total_bytes).toLocaleString() + " bytes used"));
  for(const r of rendered.slice(1)) assert.match(r.textContent,/not currently observed/);
  poolTimers[0].f();
  assert.match(rendered[0].textContent,/not currently observed/);
  assert.doesNotMatch(rendered[0].textContent,/bytes used|9,?090/);
  assert.match(ids.headroom.children[0].textContent,/9,?090 MiB/);
  assert.equal(requests,1);
});

test("stock-only dashboard stays manual until the viewer opts into polling", async () => {
  const html = readFileSync(new URL("../../internal/observerview/dashboard.html", import.meta.url), "utf8");
  const js = readFileSync(new URL("../../internal/observerview/dashboard.js", import.meta.url), "utf8");
  const item = () => ({
    children: [], handlers: {},
    append(...v) { this.children.push(...v); },
    replaceChildren() { this.children = []; },
    addEventListener(k, f) { this.handlers[k] = f; },
    click() { return this.handlers.click(); },
  });
  const ids = Object.fromEntries([...html.matchAll(/ id="([^"]+)"/g)].map(m => [m[1], item()]));
  const checkbox = html.match(/<input\b[^>]*\bid="auto"[^>]*>/)?.[0];
  assert.ok(checkbox);
  ids.auto.checked = /\schecked(?:\s|=|>)/i.test(checkbox);
  ids.token.value = "ab".repeat(32);
  let requests = 0;
  let tick;
  vm.runInNewContext(js, { AbortController, AbortSignal,
    performance,
    document: {addEventListener() {}, hidden: false, getElementById: id => ids[id], createElement: item},
    setInterval: (fn, ms) => { assert.equal(ms, 30000); tick = fn; },
    setTimeout: () => 1,
    clearTimeout: () => {},
    fetch: async () => {
      requests++;
      return {status: 200, json: async () => ({
        mode: "observation_only", observed_at: new Date().toISOString(), hosts: [],
      })};
    },
  });
  await ids.refresh.click();
  assert.equal(requests, 1);
  await tick();
  await tick();
  assert.equal(requests, 1);
  ids.auto.checked = true;
  await tick();
  assert.equal(requests, 2);
});

test("actual dashboard clears a held whole-host sample at the earlier lease deadline and on withdrawal", async () => {
  const html = readFileSync(new URL("../../internal/observerview/dashboard.html", import.meta.url), "utf8");
  const js = readFileSync(new URL("../../internal/observerview/dashboard.js", import.meta.url), "utf8");
  const item = () => ({
    children: [], handlers: {},
    append(...v) { this.children.push(...v); },
    replaceChildren() { this.children = []; },
    addEventListener(k, f) { this.handlers[k] = f; },
    click() { return this.handlers.click(); },
  });
  const ids = Object.fromEntries([...html.matchAll(/ id="([^"]+)"/g)].map(m => [m[1], item()]));
  ids.token.value = "ab".repeat(32);
  ids.auto.checked = false;
  const serverAt = Date.UTC(2026, 0, 1);
  const at = new Date(serverAt).toISOString();
  const lease = new Date(serverAt + 12000).toISOString();
  let withdrawn = false, requests = 0, elapsed = 0, wallElapsed = 0, onVisible;
  const timers = [];
  vm.runInNewContext(js, { AbortController, AbortSignal,
    Date: class extends Date { static now() { return Date.parse(at) - 600000 + wallElapsed; } },
    performance: { now: () => elapsed },
    document: {addEventListener(type, callback) { assert.equal(type, "visibilitychange"); onVisible = callback; }, hidden: false, getElementById: id => ids[id], createElement: item},
    setInterval: () => {}, clearTimeout: () => {},
    setTimeout: (f, ms) => { timers.push({f, ms}); return timers.length; },
    fetch: async () => {
      requests++;
      return {status: 200, json: async () => ({
        mode: "observation_only", observed_at: at, whole_hosts: [withdrawn
          ? {host: "reviewed", status: "unavailable", last_observed_at: at}
          : {host: "reviewed", status: "partial", last_observed_at: at, sample_expires_at: lease,
              sample: {available_ram_mib: 40}},
        ],
      })};
    },
  });
  await ids.refresh.click();
  assert.match(ids.headroom.children[0].textContent, /RAM available 40 MiB/);
  assert.equal(timers.length, 1);
  assert.equal(timers[0].ms, 12000);
  wallElapsed = 12000;
  onVisible(); // Simulate suspend: monotonic time and timers did not advance.
  assert.match(ids.headroom.children[0].textContent, /No current measurement/);
  assert.doesNotMatch(ids.headroom.children[0].textContent, /40 MiB/);
  assert.equal(requests, 1);
  withdrawn = true;
  await ids.refresh.click();
  assert.match(ids.headroom.children[0].textContent, /reviewed: unavailable/);
  assert.doesNotMatch(ids.headroom.children[0].textContent, /40 MiB/);
  assert.equal(timers.length, 1);
  assert.equal(requests, 2);

  withdrawn = false;
  await ids.refresh.click();
  assert.match(ids.headroom.children[0].textContent, /40 MiB/);
  wallElapsed -= 1;
  onVisible();
  assert.match(ids.headroom.children[0].textContent, /No current measurement/);
});

test("observation queue distinguishes no enabled label match from unavailable match data", async () => {
  const html = readFileSync(new URL("../../internal/observerview/dashboard.html", import.meta.url), "utf8");
  const js = readFileSync(new URL("../../internal/observerview/dashboard.js", import.meta.url), "utf8");
  const item = () => ({
    children: [], handlers: {},
    append(...v) { this.children.push(...v); },
    replaceChildren() { this.children = []; },
    addEventListener(k, f) { this.handlers[k] = f; },
    click() { return this.handlers.click(); },
  });
  const ids = Object.fromEntries([...html.matchAll(/ id="([^"]+)"/g)].map(m => [m[1], item()]));
  const token = "ab".repeat(32);
  const matched = {candidate_pool_ids: ["9f0baa46-e916-4126-a87f-6aba636d5c4b"]};
  const disabledIdleOnly = {candidate_pool_ids: [], idle_only_pool_ids: matched.candidate_pool_ids};
  ids.token.value = token;
  let stock = {jobs: [matched, disabledIdleOnly, {}, {candidate_pool_ids: null}, {candidate_pool_ids: [42]}, null]};
  let requests = 0;
  vm.runInNewContext(js, { AbortController, AbortSignal,
    performance, setInterval() {}, clearTimeout() {}, setTimeout: () => 1,
    document: {addEventListener() {}, hidden: false, getElementById: id => ids[id], createElement: item},
    fetch: async (path, opts) => {
      assert.equal(path, "/admin/api/v1/observer");
      assert.equal(opts.headers.Authorization, "Bearer " + token);
      requests++;
      return {status: stock === undefined ? 503 : 200, json: async () => ({
        mode: "observation_only", observed_at: "2026-01-01T00:00:00.000Z", stock, hosts: [],
      })};
    },
  });

  await ids.refresh.click();
  assert.match(ids.queue.textContent, /^6 queued jobs reported by GARM\./);
  assert.match(ids.queue.textContent, /No enabled repository pool in this observation scope matched all reported labels for 1 of these jobs\./);
  assert.match(ids.queue.textContent, /This does not check other routes or runner availability\./);
  assert.match(ids.queue.textContent, /Pool match data was unavailable for 4 of these jobs\./);
  assert.equal(requests, 1);

  stock = {jobs: [matched]};
  await ids.refresh.click();
  assert.doesNotMatch(ids.queue.textContent, /No enabled repository pool|Pool match data/);

  stock = {jobs: []};
  await ids.refresh.click();
  assert.match(ids.queue.textContent, /^0 queued jobs reported by GARM\./);
  assert.doesNotMatch(ids.queue.textContent, /No enabled repository pool|Pool match data/);

  for (const oldStock of [{}, {jobs: null}, {jobs: {}}]) {
    stock = oldStock;
    await ids.refresh.click();
    assert.equal(ids.queue.textContent, "GARM queue data is unavailable in this snapshot.");
  }

  stock = undefined;
  await ids.refresh.click();
  assert.equal(ids.queue.textContent, "GARM data is unavailable.");
  assert.equal(requests, 7);
});

test("changing the observer token clears rendered data and discards a late old response", async () => {
  const html = readFileSync(new URL("../../internal/observerview/dashboard.html", import.meta.url), "utf8");
  const js = readFileSync(new URL("../../internal/observerview/dashboard.js", import.meta.url), "utf8");
  const item = () => ({
    textContent: "", children: [], handlers: {},
    append(...v) { this.children.push(...v); },
    replaceChildren() { this.textContent = ""; this.children = []; },
    addEventListener(k, f) { this.handlers[k] = f; },
    click() { return this.handlers.click(); },
  });
  const ids = Object.fromEntries([...html.matchAll(/ id="([^"]+)"/g)].map(m => [m[1], item()]));
  const oldToken = "ab".repeat(32), newToken = "cd".repeat(32);
  ids.token.value = oldToken;
  const response = label => ({
    status: 200,
    json: async () => ({
      mode: "observation_only", observed_at: new Date().toISOString(),
      stock: {jobs: [{candidate_pool_ids: []}], supply: [{pool_id: label + "-supply"}]},
      hosts: [{host: label + "-guest-host", status: "unavailable"}],
      whole_hosts: [{
        host: label + "-whole-host", status: "partial",
        sample_expires_at: new Date(Date.now() + 60000).toISOString(),
        sample: {root_available_mib: 4096},
      }],
      incus_reported_pools: [{source: label + "-pool-host", pool: "observed", status: "unavailable"}],
    }),
  });
  const tokens = [], cleared = [];
  let resolveOld, oldSignal;
  const lateOld = new Promise(resolve => { resolveOld = resolve; });
  vm.runInNewContext(js, { AbortController, AbortSignal,
    performance,
    document: {addEventListener(){}, hidden: false, getElementById: id => ids[id], createElement: item},
    setInterval: () => {}, setTimeout: () => 1, clearTimeout: id => cleared.push(id),
    fetch: async (_path, opts) => {
      tokens.push(opts.headers.Authorization);
      if(tokens.length === 2) oldSignal = opts.signal;
      return tokens.length === 2 ? lateOld : response(tokens.length === 1 ? "old" : "new");
    },
  });

  await ids.refresh.click();
  assert.equal(ids.snapshot.hidden, false);
  assert.match(ids.queue.textContent, /queued jobs reported/);
  assert.match(ids.pools.children[0].children[0].textContent, /old-supply/);
  assert.match(ids.headroom.children[0].textContent, /old-whole-host/);
  assert.match(ids.hosts.children[0].textContent, /old-guest-host/);
  assert.match(ids["incus-pool-samples"].children[0].textContent, /old-pool-host/);

  const pending = ids.refresh.click();
  const scrubbed = () => {
    assert.equal(ids.snapshot.hidden, true);
    assert.equal(ids["incus-reported-pools"].hidden, true);
    assert.match(ids.status.textContent, /^Enter the dashboard token/);
    for (const id of ["queue", "pools", "hosts", "headroom", "incus-pool-samples"]) {
      assert.equal(ids[id].textContent, "", id);
      assert.equal(ids[id].children.length, 0, id);
    }
  };
  ids.token.value = newToken;
  ids.token.handlers.input();
  assert.deepEqual(cleared, [1]);
  assert.equal(oldSignal.aborted,true);
  assert.equal(ids.refresh.disabled,false);
  scrubbed();
  resolveOld(response("late-old"));
  await pending;
  scrubbed();

  await ids.refresh.click();
  assert.equal(ids.snapshot.hidden, false);
  assert.match(ids.headroom.children[0].textContent, /new-whole-host/);
  assert.deepEqual(tokens, ["Bearer " + oldToken, "Bearer " + oldToken, "Bearer " + newToken]);
});

test("raw Incus pool expiry uses server-relative time and conservative request elapsed time", async () => {
  const html = readFileSync(new URL("../../internal/observerview/dashboard.html", import.meta.url), "utf8");
  const js = readFileSync(new URL("../../internal/observerview/dashboard.js", import.meta.url), "utf8");
  const stamp = n => new Date(n).toISOString();
  const serverAt = Date.UTC(2026, 0, 1);
  const active = {total_bytes:"9007199254740993",used_bytes:"0",observed_at:stamp(serverAt),expires_at:stamp(serverAt+10000)};

  for (const offset of [-600000, 600000]) {
    const item = () => ({
      children: [], handlers: {},
      append(...v) { this.children.push(...v); },
      replaceChildren() { this.children = []; },
      addEventListener(k,f) { this.handlers[k]=f; },
      click() { return this.handlers.click(); },
    });
    const ids = Object.fromEntries([...html.matchAll(/ id="([^"]+)"/g)].map(m => [m[1], item()]));
    ids.token.value = "ab".repeat(32);
    ids.auto.checked = false;
    let ticks=0, wall=0, delay=2000, requests=0, onVisible, onPoll;
    const timers=[];
    const row = (source, sample) => ({source,pool:"reported-pool",status:"observed",sample});
    vm.runInNewContext(js, { AbortController, AbortSignal,
      Date: class extends Date { static now() { return serverAt + offset + wall; } },
      performance: {now:()=>ticks},
      document: {addEventListener(k,f){if(k==="visibilitychange")onVisible=f;},hidden:false,
        getElementById:id=>ids[id],createElement:item},
      setInterval: f=>{onPoll=f;}, clearTimeout:()=>{},
      setTimeout: (f,ms)=>{timers.push({f,ms});return timers.length;},
      fetch: async ()=>{
        requests++;
        ticks+=delay; wall+=delay;
        return {status:200,json:async()=>({mode:"observation_only",observed_at:stamp(serverAt),
          incus_reported_pools:[
            row("current",active),
            row("equal-expiry",{...active,expires_at:stamp(serverAt)}),
            row("future-sample",{...active,observed_at:stamp(serverAt+1)}),
            row("missing-expiry",{...active,expires_at:undefined}),
            row("missing-observed",{...active,observed_at:undefined}),
          ],
        })};
      },
    });
    const lines=()=>ids["incus-pool-samples"].children;
    const assertHidden=line=>{
      assert.match(line.textContent,/not currently observed/);
      assert.doesNotMatch(line.textContent,/bytes used|bytes available/);
    };
    await ids.refresh.click();
    assert.match(lines()[0].textContent,/bytes used/);
    for(const line of lines().slice(1))assertHidden(line);
    assert.deepEqual(timers.map(x=>x.ms),[8000]);

    wall+=8000; // Suspend: timers and monotonic clock have not advanced.
    onVisible();
    assertHidden(lines()[0]);
    assert.equal(requests,1);

    await ids.refresh.click();
    assert.match(lines()[0].textContent,/bytes used/);
    wall-=1; // A later rollback cannot extend the lease.
    onPoll();
    assertHidden(lines()[0]);
    assert.equal(requests,2);

    delay=10000; // The response took the entire lease.
    await ids.refresh.click();
    for(const line of lines())assertHidden(line);
    assert.equal(timers.length,2);
  }
});

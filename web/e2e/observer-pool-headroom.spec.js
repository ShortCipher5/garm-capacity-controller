import {readFileSync} from "node:fs";
import {test, expect} from "@playwright/test";

const html = readFileSync(new URL("../../internal/observerview/dashboard.html",import.meta.url),"utf8");
const script = readFileSync(new URL("../../internal/observerview/dashboard.js",import.meta.url),"utf8");
const origin = "https://observer.invalid";
const token = "ab".repeat(32);
async function dashboard(page,read) {
  await page.route(origin+"/**",async route=>{
    const req=route.request(), path=new URL(req.url()).pathname;
    if(req.method()!=="GET") return route.abort();
    if(path==="/admin/observer")return route.fulfill({contentType:"text/html",body:html});
    if(path==="/admin/observer.js")return route.fulfill({contentType:"application/javascript",body:script});
    if(path==="/admin/api/v1/observer" && req.headers().authorization==="Bearer "+token)return read(route);
    return route.fulfill({status:401});
  });
  await page.goto(origin+"/admin/observer");
  await page.getByLabel("Dashboard token").fill(token);
  await page.getByLabel("Refresh every 30 seconds").uncheck();
}
const view=(now)=>({mode:"observation_only",observed_at:new Date(now).toISOString(),hosts:[],whole_hosts:[{
  host:"worker-a",status:"partial",sample_expires_at:new Date(now+90000).toISOString(),sample:{root_available_mib:91},runner_storage_status:"observed",
  runner_pool:{name:"runner-data",total_bytes:"9007199254740993",available_bytes:"0",observed_at:new Date(now-1000).toISOString(),expires_at:new Date(now+2000).toISOString()}
}]});
test("exact runner pool is separate from root and expires with auto-refresh disabled",async({page})=>{
  const now=Date.now(); await page.clock.install({time:new Date(now)});
  let calls=0;await dashboard(page,r=>{calls++;return r.fulfill({json:view(now)})});
  await page.getByRole("button",{name:"Load live view"}).click();
  const row=page.locator("#headroom");
  await expect(row).toContainText("Runner storage pool runner-data: 0 of");
  await expect(row).toContainText("9,007,199,254,740,993 bytes available");
  await expect(row).toContainText("/ available 91 MiB");
  await page.clock.fastForward(2001);
  await expect(row).toContainText("no current verified reading");
  await expect(row).not.toContainText("runner-data");
  await expect(row).toContainText("/ available 91 MiB");
  expect(calls).toBe(1);
});
test("changing dashboard credentials does not restore an in-flight private snapshot",async({page})=>{
  let entered,resume;const arrived=new Promise(r=>{entered=r}), wait=new Promise(r=>{resume=r});
  await dashboard(page,async r=>{entered();await wait;await r.fulfill({json:view(Date.now())})});
  await page.getByRole("button",{name:"Load live view"}).click();
  await arrived;
  await page.getByLabel("Dashboard token").fill("");
  resume();
  await expect(page.getByRole("button",{name:"Load live view"})).toBeEnabled();
  await expect(page.locator("#snapshot")).toBeHidden();
  await expect(page.locator("#headroom")).toBeEmpty();
});

test("whole-host counters and any pool reading expire together without another request",async({page})=>{
  const now=Date.now(); await page.clock.install({time:new Date(now)});
  const snapshot=view(now), target=snapshot.whole_hosts[0];
  target.sample.cpu_idle_basis_points=0;
  target.sample_expires_at=new Date(now+5000).toISOString();
  target.runner_pool.expires_at=new Date(now+15000).toISOString();
  let requests=0;await dashboard(page,r=>{requests++;return r.fulfill({json:snapshot})});
  await page.getByRole("button",{name:"Load live view"}).click();
  const row=page.locator("#headroom");
  await expect(row).toContainText("CPU idle 0 %");
  await expect(row).toContainText("Runner storage pool runner-data: 0 of");
  await page.clock.fastForward(5001);
  await expect(row).toContainText("worker-a: stale.");
  await expect(row).not.toContainText("CPU idle");
  await expect(row).not.toContainText("91 MiB");
  await expect(row).not.toContainText("runner-data");
  await page.clock.fastForward(15000);
  await expect(row).toContainText("No current measurement.");
  expect(requests).toBe(1);
});

test("raw Incus pool usage is separate and expires with no guests or browser refresh",async({page})=>{
  const now=Date.now(); await page.clock.install({time:new Date(now)});
  const snapshot={mode:"observation_only",observed_at:new Date(now).toISOString(),hosts:[],
    incus_reported_pools:[
      {source:"idle-worker",pool:"configured-pool",status:"observed",sample:{
        total_bytes:"18446744073709551615",used_bytes:"0",observed_at:new Date(now-1000).toISOString(),expires_at:new Date(now+4000).toISOString()
      }},
      {source:"blocked",pool:"missing-pool",status:"unavailable"}
    ]};
  let requests=0;await dashboard(page,r=>{requests++;return r.fulfill({json:snapshot})});
  await page.getByRole("button",{name:"Load live view"}).click();
  await expect(page.getByRole("heading",{name:"Incus-reported pool usage"})).toBeVisible();
  const rows=page.locator("#incus-pool-samples");
  await expect(rows).toContainText("idle-worker · configured-pool: 0 of 18,446,744,073,709,551,615 bytes used");
  await expect(rows).toContainText("blocked · missing-pool: Incus usage is not currently observed.");
  await expect(rows).not.toContainText("bytes available");
  await expect(page.locator("#headroom")).toContainText("No whole-server source configured.");
  await page.clock.fastForward(4001);
  await expect(rows).toContainText("idle-worker · configured-pool: Incus usage is not currently observed.");
  await expect(rows).not.toContainText("18,446,744");
  expect(requests).toBe(1);
});

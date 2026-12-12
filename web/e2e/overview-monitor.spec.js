import {expect} from "@playwright/test";
import {test} from "./fixtures.js";

async function fixture(page) {
  const clock = Date.now();
  await page.clock.install({time:new Date(clock)});
  const reads = {overview:0, summary:0, usage:0, failure:false};
  const budget = {cpu_millis:1000,ram_mib:1000,runners:4,disk_mib:0};
  const allocated = {cpu_millis:800,ram_mib:100,runners:1,disk_mib:20};
  const global = {id:"global",budget,allocated};
  page.on("request",req => {
    if (req.url().includes("/admin/api/")) expect(req.method()).toBe("GET");
    if (req.url().includes("/usage/")) reads.usage++;
  });
  await page.route("**/admin/api/v1/overview", async route => {
    reads.overview++;
    if (reads.failure) return route.fulfill({status:401});
    const now = await page.evaluate(() => Date.now());
    const at = delta => new Date(now + delta).toISOString();
    const host = {id:"host-a",mode:"enabled",backend_binding_status:"bound_observation",
      observation_fresh:true,observed_at:at(-1000),observation_valid_until:at(30000),
      new_claims_paused:false,last_observed_healthy:true,allocated,budget,
      detected:{...budget,runners:0},runner_states:{active:0,held:1,idle:0,provisioning:0,retiring:0,reserved:0,other:0},
      runner_disk_health:[{storage_pool:"fixture",state:"current",observed_at:at(-1000),expires_at:at(15000),
        total_bytes:"50000",available_bytes:"4000",total_inodes:"2000",available_inodes:"1000"}]};
    await route.fulfill({json:{mode:"experimental-ledger",management_enabled:false,policy_revision:"f".repeat(64),
      experimental_provisioning_enabled:true,admission_ready:true,epoch:reads.overview,
      immutable_execution_plans:1,legacy_unplanned_reservations:0,legacy_source_preparations:0,
      observed_at:at(0),global,hosts:[host],pools:[],states:{},events:[]}});
  });
  await page.route("**/admin/api/v1/scaling-summary", async route => {
    reads.summary++;
    const observed_at = await page.evaluate(() => new Date().toISOString());
    await route.fulfill({json:{observed_at,global,groups:[{id:"team",name:"Builders",hosts:["host-a"],pools:[],
      limit:budget,charged:{...allocated,runners:reads.summary === 1 ? 4 : 1},controller_max_runners:4,live_allocated_runners:4}]}});
  });
  await page.goto("/");
  await page.getByLabel("Admin read token").fill("a".repeat(64));
  await page.getByRole("button",{name:"Connect read-only"}).click();
  await expect(page.locator("#server-host-a")).toContainText("Backend connection observation: Healthy");
  return reads;
}

test("health and disk expire independently, warning settings and links use the exact server",async ({page})=>{
  const reads = await fixture(page);
  const attention = page.locator(".fleet-attention");
  const card = page.locator("#server-host-a");
  await expect(card).toContainText("Disk unknown");
  await expect(attention.getByRole("link",{name:/bytes unavailable/})).toHaveAttribute("href","#server-host-a");
  await expect(attention.getByRole("link",{name:/1 held/})).toHaveAttribute("href","#lifecycle");
  await page.clock.fastForward(15001);
  await expect(attention).toContainText("Runner storage reading expired");
  await expect(card).not.toContainText("bytes available");
  await expect(card).toContainText("Backend connection observation: Healthy");
  await page.clock.fastForward(15001);
  await expect(card).toContainText("Unavailable or stale");
  await expect(attention).toContainText("Observation stale or unavailable");
  await page.getByLabel("Show hosts",{exact:true}).selectOption("stale");
  await expect(page.locator("#hosts")).toContainText("Showing 1 of 1");
  await attention.getByText("Notification settings").click();
  await page.getByLabel("Warn when a declared budget reaches").selectOption("80");
  await expect(attention).toContainText("80% of declared capacity reserved (CPU)");
  await page.getByLabel("Warn about held runners").uncheck();
  await expect(attention.getByRole("link",{name:/1 held/})).toHaveCount(0);
  await attention.getByRole("button",{name:"Reset warning settings"}).click();
  expect(await page.evaluate(()=>localStorage.getItem("garm.console.notifications.v1"))).toBeNull();
  await page.clock.fastForward(120000);
  expect(reads.overview).toBe(1);
  expect(reads.summary).toBe(0);
});

test("opt-in polling only reads the overview and a previously loaded summary, stops on authorization loss",async ({page})=>{
  const reads = await fixture(page);
  const attention = page.locator(".fleet-attention");
  await page.getByLabel("Refresh overview every minute").check();
  await page.clock.fastForward(60001);
  await expect(page.locator(".snapshot-meta")).toContainText("Epoch 2");
  expect(reads.summary).toBe(0);
  await page.getByRole("button",{name:"Load scaling summary"}).click();
  await expect(attention).toContainText("90% of the group budget");
  await page.clock.fastForward(60001);
  await expect(page.locator(".snapshot-meta")).toContainText("Epoch 3");
  await expect(attention).toContainText("Group usage observed");
  await expect(attention).not.toContainText("90% of the group budget");
  expect(reads.summary).toBe(2);
  expect(reads.usage).toBe(1);
  reads.failure = true;
  await page.clock.fastForward(60001);
  await expect(page.getByText(/Read token rejected or expired/)).toBeVisible();
  await page.clock.fastForward(120000);
  expect(reads.overview).toBe(4);
  expect(reads.summary).toBe(2);
});

test("hidden and offline tabs withdraw measurements and reconnect only while enabled",async ({page,context})=>{
  const reads = await fixture(page);
  const card = page.locator("#server-host-a");
  const setVisible = visible => page.evaluate(value=>{
    Object.defineProperty(document,"visibilityState",{configurable:true,value:value ? "visible" : "hidden"});
    document.dispatchEvent(new Event("visibilitychange"));
  },visible);
  await page.getByLabel("Refresh overview every minute").check();
  await setVisible(false);
  await expect(card).toContainText("Unavailable or stale");
  await expect(card).not.toContainText("bytes available");
  await page.clock.fastForward(120000);
  expect(reads.overview).toBe(1);
  await setVisible(true);
  await expect(page.locator(".snapshot-meta")).toContainText("Epoch 2");
  await context.setOffline(true);
  await expect(page.locator(".overview-monitor")).toContainText("Offline");
  await expect(card).toContainText("Unavailable or stale");
  await page.clock.fastForward(120000);
  expect(reads.overview).toBe(2);
  await page.getByLabel("Refresh overview every minute").uncheck();
  await context.setOffline(false);
  await page.clock.fastForward(120000);
  await expect(card).toContainText("Unavailable or stale");
  expect(reads.overview).toBe(2);
  await page.getByRole("button",{name:"Refresh snapshot",exact:true}).click();
  await expect(card).toContainText("Backend connection observation: Healthy");
  await page.getByLabel("Refresh overview every minute").check();
  await page.getByRole("button",{name:"Disconnect",exact:true}).click();
  await page.clock.fastForward(120000);
  expect(reads.overview).toBe(3);
});

import { readFile } from "node:fs/promises";
import { chromium, expect } from "@playwright/test";

const fixture = JSON.parse(await readFile(process.argv[2], "utf8"));
if (new URL(fixture.origin).hostname !== "127.0.0.1") throw new Error("Expected a disposable loopback fixture");
const browser = await chromium.launch({
  args: [`--ignore-certificate-errors-spki-list=${fixture.spki}`],
  ...(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {}),
});
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(10_000);
  await page.goto(fixture.origin);
  await page.getByLabel("Admin read token").fill(fixture.read);
  const overview = page.waitForResponse(response => new URL(response.url()).pathname === "/admin/api/v1/overview");
  await page.getByRole("button", { name: "Connect read-only" }).click();
  const response = await overview;
  expect(response.status()).toBe(200);
  const data = await response.json();
  const fleet = page.getByRole("region", { name: "Fleet inventory" });
  const summary = data.fleet_summary;
  if (["prepared", "withdrawing"].includes(fixture.phase)) {
    const ready = fixture.phase === "prepared";
    expect(data.global.allocated).toEqual({ cpu_millis: 1000, ram_mib: 1024, disk_mib: 4096, runners: 1 });
    expect(summary.live_lane_sizes).toEqual([]);
    const slots = summary.dir_preparations.filter(row => row.state !== "none");
    expect(slots).toHaveLength(1);
    expect(slots[0]).toMatchObject({
      host: "host-a", state: fixture.phase, desired: +ready, effective: +ready,
      confirmed: +ready, held: +!ready, desired_registered_idle: 0, effective_registered_idle: 0,
    });
    const group = fleet.getByRole("region", { name: "Unregistered prepared capacity" });
    const row = group.getByRole("listitem").filter({hasText: slots[0].pool});
    await expect(row).toContainText(`Prepared minimum · desired ${+ready} · effective ${+ready} · confirmed ${+ready} · held ${+!ready}`);
    await expect(row).toContainText("Registered idle · desired 0 · effective 0");
    await expect(row).toContainText(ready ? "Preparation confirmed" : "Withdrawal is unconfirmed");
  } else {
    await checkLanes(data, summary, fleet);
  }
} finally {
  await browser.close();
}

async function checkLanes(data, summary, fleet) {
  const released = fixture.phase === "released";
  const reserved = fixture.phase === "reserved";
  expect(data.global.allocated).toEqual(released
    ? { cpu_millis: 0, ram_mib: 0, disk_mib: 0, runners: 0 }
    : { cpu_millis: 4000, ram_mib: 5120, disk_mib: 12288, runners: 2 });
  expect(summary.live_lane_sizes).toHaveLength(released ? 0 : 2);
  if (!released) {
    const sizes = fleet.getByRole("region", { name: "Live allocations by original size" });
    for (const cpu of [1, 3]) {
      const row = sizes.getByRole("listitem").filter({ hasText: `host-a · ${cpu} CPU` });
      await expect(row).toContainText(reserved ? "1 reserved · 0 charged" : "0 reserved · 1 charged");
    }
  }
  if (fixture.phase === "waiting") {
    const waits = fleet.getByRole("region", { name: "Recent placement refusals" });
    await expect(waits).toContainText("Job 93 · host-a");
    await expect(waits).toContainText("fleet CPU limit");
  } else {
    expect(summary.recent_waits).toEqual([]);
  }
  await fleet.getByText("Recent allocation receipts", { exact: true }).click();
  for (const id of released ? [91, 92, 93] : [91, 92]) {
    const row = fleet.getByRole("listitem").filter({hasText: `Job ${id} · host-a`});
    await expect(row).toContainText(id === 92 ? "3 CPU · 4096 MiB RAM · 8192 MiB disk" : "1 CPU · 1024 MiB RAM · 4096 MiB disk");
    if (released) await expect(row).toContainText("View retirement receipt");
  }
}

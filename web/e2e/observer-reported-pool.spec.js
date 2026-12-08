import {readFileSync} from "node:fs";
import {expect, test} from "@playwright/test";

const html = readFileSync(new URL("../../internal/observerview/dashboard.html", import.meta.url), "utf8");
const script = readFileSync(new URL("../../internal/observerview/dashboard.js", import.meta.url), "utf8");
const origin = "https://observer.invalid";
const token = "ab".repeat(32);

test.use({locale: "en-US"});

test("Incus-reported pool usage preserves exact counts and expires without a refresh", async ({page}) => {
  const now = Date.UTC(2026, 0, 1, 12);
  const stamp = ms => new Date(ms).toISOString();
  await page.clock.install({time: new Date(now - 10000)});
  await page.clock.pauseAt(new Date(now));
  const snapshot = {
    mode: "observation_only",
    observed_at: stamp(now),
    hosts: [],
    incus_reported_pools: [
      {
        source: "fixture-a", pool: "raw-pool-a", status: "observed",
        sample: {
          total_bytes: "18446744073709551615", used_bytes: "9007199254740993",
          observed_at: stamp(now - 1000), expires_at: stamp(now + 4000),
        },
      },
      {
        source: "fixture-b", pool: "raw-pool-b", status: "observed",
        sample: {
          total_bytes: "100002", used_bytes: "100001",
          observed_at: stamp(now - 2000), expires_at: stamp(now - 1000),
        },
      },
      {source: "fixture-c", pool: "raw-pool-c", status: "unavailable"},
    ],
  };
  let requests = 0;
  await page.route(origin + "/**", async route => {
    const req = route.request(), path = new URL(req.url()).pathname;
    if (req.method() !== "GET") return route.abort();
    if (path === "/admin/observer") return route.fulfill({contentType: "text/html", body: html});
    if (path === "/admin/observer.js") return route.fulfill({contentType: "application/javascript", body: script});
    if (path === "/admin/api/v1/observer" && req.headers().authorization === "Bearer " + token) {
      requests++;
      return route.fulfill({json: snapshot});
    }
    return route.fulfill({status: 401});
  });

  await page.goto(origin + "/admin/observer");
  await page.getByLabel("Dashboard token").fill(token);
  await page.getByLabel("Refresh every 30 seconds").uncheck();
  await page.getByRole("button", {name: "Load live view"}).click();
  await expect(page.getByRole("heading", {name: "Incus-reported pool usage"})).toBeVisible();
  const rows = page.locator("#incus-pool-samples");
  await expect(rows).toContainText("fixture-a · raw-pool-a: 9,007,199,254,740,993 of 18,446,744,073,709,551,615 bytes used");
  await expect(rows).toContainText("fixture-b · raw-pool-b: Incus usage is not currently observed.");
  await expect(rows).toContainText("fixture-c · raw-pool-c: Incus usage is not currently observed.");
  await expect(rows).not.toContainText(/100,00[12]|bytes available|runner capacity/i);

  await page.clock.runFor(4001);
  await expect(rows).toContainText("fixture-a · raw-pool-a: Incus usage is not currently observed.");
  await expect(rows).not.toContainText(/9,007,199|18,446,744|bytes used|bytes available|runner capacity/i);
  expect(requests).toBe(1);
});

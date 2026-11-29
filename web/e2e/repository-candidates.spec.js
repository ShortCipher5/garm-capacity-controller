import { expect } from "@playwright/test";
import { test } from "./fixtures.js";

test("operator discovers and reviews a new installation repository without registration or writes", async ({ page }) => {
  // Observe, never intercept: Chromium uses the fixture SPKI pin and both
  // requests exercise the real authenticated Go handlers.
  const catalogRequests = [];
  const writes = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/admin/api/v1/repository-candidates")) catalogRequests.push(request);
    if (path.startsWith("/admin/api/") && !["GET", "HEAD"].includes(request.method())) {
      writes.push({ path, method: request.method() });
    }
  });

  await page.goto("/");
  await page.getByLabel("Admin read token").fill("a".repeat(64));
  await page.getByRole("button", { name: "Connect read-only" }).click();

  const panel = page.getByRole("region", { name: "GitHub repository onboarding" });
  await expect(panel).toBeVisible();
  expect(catalogRequests).toHaveLength(0);
  await panel.getByRole("button", { name: "Discover GitHub repositories" }).click();
  await panel.getByRole("combobox").selectOption("9007199254740993");
  await expect(panel.getByRole("heading", { name: "demo/new-project" })).toBeVisible();
  await expect(panel).toContainText("Immutable GitHub repository ID: 9007199254740993");
  await expect(panel).toContainText("pool attachment and live scaling are not enabled");
  expect(catalogRequests).toHaveLength(1);
  expect(catalogRequests[0].method()).toBe("GET");
  expect(await catalogRequests[0].headerValue("authorization")).toBe("Bearer " + "a".repeat(64));
  await panel.getByRole("button",{name:"Verify current repository access"}).click();
  await expect(panel).toContainText("Verified repository and owner ID 72");
  await expect(panel).toContainText("GARM write permissions are not verified");
  expect(catalogRequests).toHaveLength(2);
  expect(catalogRequests[1].method()).toBe("GET");
  expect(new URL(catalogRequests[1].url()).pathname).toBe("/admin/api/v1/repository-candidates/review/9007199254740993");
  expect(writes).toEqual([]);
});

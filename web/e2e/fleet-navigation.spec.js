import { expect } from "@playwright/test";
import { test } from "./fixtures.js";

test("mobile fleet navigation and local warning settings survive a fresh connection", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const connect = async () => {
    await page.goto("/");
    await page.getByLabel("Admin read token").fill("a".repeat(64));
    await page.getByRole("button", { name: "Connect read-only" }).click();
  };
  await connect();
  const nav = page.getByRole("navigation", { name: "Fleet navigation" });
  await nav.getByRole("link", { name: "Servers", exact: true }).click();
  await expect(page).toHaveURL(/#servers$/);
  await nav.getByRole("link", { name: "Settings", exact: true }).click();
  const threshold = page.getByLabel("Warn when a declared budget reaches");
  await threshold.selectOption("70");
  await page.getByRole("button", { name: "Disconnect" }).click();
  await connect();
  await nav.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(threshold).toHaveValue("70");
  expect(await page.evaluate(() => Object.keys(localStorage))).toEqual(["garm.console.notifications.v1"]);
});

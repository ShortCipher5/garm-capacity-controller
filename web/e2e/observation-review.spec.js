import { test } from "./fixtures.js";
import { expect } from "@playwright/test";

test("real archive, recorded fleet, holdout, costs and retention on reconnect", async ({
  page,
}) => {
  test.skip(
    process.env.GARM_E2E_OBSERVATIONS !== "synthetic",
    "Requires the isolated archive fixture",
  );
  test.setTimeout(150000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const archive = page.locator("#observation-review");
  const prefix = process.env.DAILY_CAPTURE;
  async function connect() {
    await page.goto("/");
    await page.getByLabel("Admin read token").fill("a".repeat(64));
    await page.getByRole("button", { name: "Connect read-only" }).click();
    await archive.locator("summary").first().click();
    await archive.getByLabel("Evidence source").selectOption("true");
    await archive.getByRole("button", { name: "Read archive" }).click();
    await expect(archive).toContainText("13 retained jobs");
  }
  await connect();
  await archive.getByRole("button", { name: "Load older events" }).click();
  await expect(archive.getByText("Load older events")).toHaveCount(0);
  await expect(archive).toContainText("First-round rank");
  const shot = async (selector, key, width) => {
    await page.setViewportSize({ width, height: width === 390 ? 844 : 960 });
    await selector.evaluate((el) => el.scrollIntoView());
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBeTruthy();
    if (prefix)
      await page.screenshot({
        path: prefix + "-" + key + "-" + width + ".png",
      });
  };
  await archive.getByRole("button",{name:"Compare 24 hours"}).click();
  const account=archive.getByRole("region",{name:"Fleet CPU accounting"});
  await expect(account).toContainText("10 of 13 job identities measured");
  await expect(account).toContainText("Matched jobs");
  await expect(account).toContainText("Koryun");
  await shot(account,"accounting",1440);
  await shot(account,"accounting",820);
  await expect(archive).toContainText("Slow Execution s");
  await archive.getByRole("button", { name: "#107", exact: true }).first().click();
  const performance=archive.getByRole("region",{name:"Review the performance change"});
  await expect(performance).toBeVisible();
  await shot(archive.locator("#selected-original"),"slow-job",1440);
  await shot(archive, "archive", 1440);
  await shot(archive.locator("h3").first(), "ranking", 820);
  await archive
    .locator(".history-bars button")
    .filter({ hasText: "Koryun / build #101" })
    .click();
  await archive
    .getByText("Lifecycle timeline", { exact: false })
    .first()
    .click();
  await expect(archive).toContainText("Guest startup");
  await archive
    .getByText("Lifecycle timeline", { exact: false })
    .first()
    .click();
  await archive.getByText("Measured resources and profile review").click();
  await expect(archive).toContainText("Held-out peaks fit");
  await shot(archive.locator("h3").first(), "sizing", 1440);
  await shot(archive.locator("h3").first(), "sizing", 390);
  await archive.getByText("Replay recorded routes", { exact: true }).click();
  await archive.getByLabel("Group and policy").selectOption({ index: 1 });
  await archive.getByLabel("Exclude server").selectOption("birch");
  await archive.getByLabel(/Add compatible copy/).check();
  await expect(archive).toContainText("Proposed model");
  await archive.getByLabel("Placement strategy").selectOption("best");
  await archive.getByLabel("Monthly fleet cost").fill("180");
  await archive.getByLabel("Monthly added cost").fill("60");
  await expect(archive).toContainText("Monthly 240.00");
  await archive.getByText("Host pressure and scratch growth").click();
  await expect(archive).toContainText("storage_available_inodes");
  await archive.getByText("Observed demand and coverage").click();
  await expect(archive).toContainText("RobotechBridge");
  await shot(archive.getByText("Observed demand and coverage"), "demand", 820);
  await archive.getByText("Residency and ownership cost").click();
  await archive.getByLabel("Cost server").selectOption("atlas");
  await archive.getByLabel("Ownership cost", { exact: true }).fill("220");
  await archive.getByLabel("Supplied slots").fill("12");
  await expect(archive).toContainText("of 220.00");
  await shot(
    archive.getByText("Replay recorded routes", { exact: true }),
    "planning",
    1440,
  );
  await account.getByLabel("Group measured usage by").selectOption("group");
  await account.getByRole("button",{name:"Shared builds"}).click();
  await expect(archive.getByLabel('Archive group')).toHaveValue("Shared builds");
  await archive.locator(".history-bars button").filter({hasText:"Koryun / build #107"}).click();
  await archive.getByRole("button",{name:"Inspect only this job"}).click();
  await expect(archive.getByLabel("Archive job_id")).toHaveValue("107");
  await archive.getByRole("button",{name:"Compare with 30 days of repository history"}).click();
  await expect(archive.locator("#selected-original")).toContainText("job 107");
  await expect(performance).toBeVisible();
  await page.reload();
  await connect();
  expect(errors).toEqual([]);
});

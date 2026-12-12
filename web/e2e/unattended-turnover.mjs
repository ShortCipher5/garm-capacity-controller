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
  expect(data.global.allocated).toEqual({ cpu_millis: 0, ram_mib: 0, disk_mib: 0, runners: 0 });
  await expect(page.getByRole("heading", { name: "Allocation overview" })).toBeVisible();
  const fleet = page.getByRole("region", { name: "Fleet inventory" });
  await fleet.getByText("Recent allocation receipts", { exact: true }).click();
  for (const lane of fixture.lanes) {
    const item = fleet.getByRole("listitem").filter({ has: page.getByText(`Job ${lane.job_id} · ${lane.host}`, { exact: true }) });
    await expect(item).toContainText(lane.request_key);
    await item.getByText("View retirement receipt", { exact: true }).click();
    for (const key of ["stock_request_key", "original_sha256", "allocation_sha256", "release_id", "receipt_sha256", "checkpoint_sha256"]) {
      await expect(item.getByText(lane.release[key], { exact: true }).first()).toBeVisible();
    }
    await expect(item.locator("time")).toHaveAttribute("datetime",lane.release.released_at);
  }
  await page.getByRole("button", { name: "Load timing snapshot" }).click();
  const recorded = page.getByRole("region", { name: "Recorded runner assignments" });
  await expect(recorded).toBeVisible();
  await expect(page.getByText(/Partial coverage: not all requested observations were included/)).toBeVisible();
  const table = recorded.getByRole("table").first();
  await expect(table.getByRole("row")).toHaveCount(4);
  for (const j of fixture.jobs) {
    const row = table.getByRole("row").filter({has:page.getByRole("rowheader",{name:String(j.Job),exact:true})});
    await expect(row).toContainText(`${j.Workflow} · repository ${j.Repository}`);
    await expect(row).toContainText(`${j.Run} · attempt ${j.Attempt}`);
    await expect(row).toContainText(`${j.Host} · runner ${j.Runner}`);
    await expect(row).toContainText(`${j.Profile} · revision ${j.Revision}`);
    await expect(row).toContainText("Completed · Success");
    await row.getByText("CPU, memory and disk", { exact: true }).click();
    await expect(row).toContainText(`average ${j.AverageCPU} mCPU, interval peak ${j.PeakCPU} mCPU`);
    await expect(row).toContainText(`time-weighted mean ${j.MeanRAM} B`);
    await expect(row).toContainText(`sampled peak ${j.PeakRAM} B`);
    for (const [label, value] of [
      ["Disk read", `${j.Job} KiB over`],
      ["Disk written", `${2 * j.Job} KiB over`],
      ["Disk used", `sampled peak ${j.Job} MiB across 2 gauge samples`],
    ]) {
      const term = row.getByText(label, { exact: true });
      await expect(term).toBeVisible();
      const measurement = term.locator("..").locator("dd");
      await expect(measurement).toContainText(value);
      if (label !== "Disk used") await expect(measurement).toContainText("partial coverage");
    }
  }
  const selected = fixture.jobs[0];
  const filters = page.getByRole("group", {name:"Filter workflow history"});
  for (const [name, value] of [["Run ID",selected.Run],["Attempt number",selected.Attempt],["Job ID",selected.Job],["Runner registration ID",selected.Runner]]) {
    await filters.getByLabel(name,{exact:true}).fill(String(value));
  }
  await expect(table.getByRole("row")).toHaveCount(2);
  await recorded.getByText("Compare weekly runner usage").click();
  await recorded.getByLabel("Assignment metric").selectOption("used");
  const comparison = recorded.getByRole("table", {name:"Weekly assignment comparison"});
  const recent = comparison.getByRole("row").filter({hasText:"Last 7 days"});
  await expect(recent).toContainText("Success 1");
  await expect(recent).toContainText("1 of 1");
  await expect(recent).toContainText(selected.Job + " MiB");
  await expect(comparison.getByRole("row").filter({hasText:"Previous 7 days"})).toContainText("No observations");
  await filters.getByRole("button",{name:"Clear filters"}).click();
  await expect(table.getByRole("row")).toHaveCount(4);
  const sizing = page.getByRole("region", {name: "Runner sizing (advisory)"});
  await sizing.getByRole("button", {name: "Load sizing snapshot"}).click();
  const choices = sizing.getByRole("combobox", {name: "Comparable workflow cohort"});
  await expect(choices).toBeVisible();
  for (const {Workflow, Repository, Profile, Revision} of fixture.jobs) {
    const label = `repo ${Repository} · workflow ${Workflow} · workflow-wide · ${Profile} rev ${Revision} (`;
    const option = choices.getByRole("option").filter({hasText: label});
    await choices.selectOption(await option.getAttribute("value"));
    const advisory = sizing.locator("[data-ci-sizing-advisory]");
    const retries = fixture.jobs.filter(j => j.Workflow === Workflow && j.Repository === Repository &&
      j.Profile === Profile && j.Revision === Revision && j.Attempt > 1).length;
    expect(retries).toBeGreaterThan(0);
    await expect(advisory).toContainText(`Workflow ${Workflow}, repository ${Repository},`);
    await expect(advisory).toContainText(`profile ${Profile}, revision ${Revision}.`);
    await expect(advisory).toContainText("Workflow-wide aggregate");
    await expect(advisory).toContainText("No confirmed primary completion");
    await expect(advisory.getByText("Eligible samples", {exact:true}).locator("..").locator("dd"))
      .toHaveText(`${retries} (0 successful primary, ${retries} retried)`);
    await expect(advisory).toContainText("Insufficient confidence");
    await expect(advisory).not.toContainText("Switch review target");
    await expect(advisory).not.toContainText("Suggested volume floor");
  }
  console.log("Verified three retired jobs, CPU, RAM and per-job disk samples, retry exclusion, three original retirement receipts and zero charged resources.");
} finally {
  await browser.close();
}

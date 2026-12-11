import { chromium, expect } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { getCACertificates, setDefaultCACertificates } from "node:tls";

const fixture = JSON.parse(await readFile(process.argv[2], "utf8"));
if (!/^https:\/\/127\.0\.0\.1:\d{1,5}$/.test(fixture.origin)) throw new Error("A disposable loopback HTTPS fixture is required.");
// Playwright's client-certificate transport verifies the fixture CA. A plain
// context without a certificate trusts only the generated server SPKI.
setDefaultCACertificates([...getCACertificates("default"), await readFile(fixture.ca, "utf8")]);
const browser = await chromium.launch({
  args: [`--ignore-certificate-errors-spki-list=${fixture.spki}`],
  ...(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {}),
});

async function dashboard(context) {
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  await page.goto(fixture.origin);
  await page.getByLabel("Admin read token").fill(fixture.read);
  await page.getByRole("button", { name: "Connect read-only" }).click();
  await expect(page.getByRole("heading", { name: "Allocation overview" })).toBeVisible();
  return page;
}

const submit = async (page, button, status) => {
  const write = page.waitForResponse(response => new URL(response.url()).pathname === "/admin/api/v1/fleet-policy" && response.request().method() === "POST");
  await button.click();
  expect((await write).status()).toBe(status);
};

async function newProfile(page, name) {
  const profiles = page.locator("#profile-management");
  await profiles.getByRole("button", { name: "New profile", exact: true }).click();
  const form = profiles.locator(".profile-form");
  await form.getByLabel("Starting size").selectOption("medium");
  await form.getByLabel("Profile name").fill(name);
  return form;
}

try {
  const readerContext = await browser.newContext();
  const reader = await dashboard(readerContext);
  const denied = await newProfile(reader, "denied-size");
  await denied.getByLabel("Profile management write token").fill(fixture.write);
  await submit(reader, denied.getByRole("button", { name: "Save profile", exact: true }), 403);
  await expect(reader.locator("#profile-management").getByRole("status")).toContainText("enrolled operator client certificate");
  await readerContext.close();

  const operatorContext = await browser.newContext({ clientCertificates: [{ origin: fixture.origin, certPath: fixture.cert, keyPath: fixture.key }] });
  const operator = await dashboard(operatorContext);
  const profile = await newProfile(operator, "browser-medium");
  await profile.getByLabel("Profile management write token").fill(fixture.read);
  await submit(operator, profile.getByRole("button", { name: "Save profile", exact: true }), 401);
  await profile.getByLabel("Profile management write token").fill(fixture.write);
  await submit(operator, profile.getByRole("button", { name: "Save profile", exact: true }), 200);
  const row = operator.locator("#profile-management").getByRole("row").filter({ hasText: "browser-medium" });
  await expect(row).toContainText("4,096 MiB");
  await row.getByRole("button", { name: "Edit", exact: true }).click();
  await profile.getByLabel("Memory (MiB)").fill("3072");
  await profile.getByLabel("Disk (MiB)").fill("8192");
  await profile.getByLabel("Profile management write token").fill(fixture.write);
  await submit(operator, profile.getByRole("button", { name: "Save profile", exact: true }), 200);
  await expect(row).toContainText("3,072 MiB");

  const mapping = operator.locator(".card").filter({has:operator.getByRole("heading", {name:"Pool runner-size mappings"})});
  await mapping.getByRole("button",{name:"Load mappings and saved sizes"}).click();
  await mapping.getByLabel("Configured pool template").selectOption("existing-pool");
  await mapping.getByLabel("Saved runner size").selectOption("browser-medium");
  await mapping.getByRole("button",{name:"Review mapping"}).click();
  await mapping.getByLabel("Separate management token").fill(fixture.write);
  // The writer commits the request over real mTLS. Drop the response at the
  // browser boundary and verify the original operation using a read-only lookup.
  const attempts = [];
  operator.on("request", req => {
    if (new URL(req.url()).pathname === "/admin/api/v1/fleet-policy" && req.method() === "POST" && req.postDataJSON().pool_mapping) attempts.push(req.postDataJSON());
  });
  await operator.evaluate(() => {
    const original = window.fetch.bind(window);
    window.fetch = async (...args) => {
      const response = await original(...args);
      if (args[0] === "/admin/api/v1/fleet-policy" && response.ok) {
        window.fetch = original;
        throw new TypeError("Fixture lost committed writer response");
      }
      return response;
    };
  });
  await submit(operator, mapping.getByRole("button",{name:"Record mapping"}),200);
  await expect(mapping.getByRole("status")).toContainText("Outcome unknown");
  await mapping.getByLabel("Receipt management token").fill(fixture.write);
  await mapping.getByRole("button",{name:"Check original policy receipt"}).click();
  await expect(mapping.getByText(/The active writer recorded request/)).toContainText(attempts[0].operation_id);
  expect(attempts).toHaveLength(1);
  await mapping.getByRole("button",{name:"Load mappings and saved sizes"}).click();
  await expect(mapping.locator("li")).toContainText("browser-medium, 2 vCPU / 3072 MiB RAM / 8192 MiB disk");

  const policy = operator.locator("#broker-policy");
  const commissioned = policy.getByRole("group", { name: "Group 1", exact: true });
  await expect(policy.getByRole("button", { name: "Add server group", exact: true })).toBeDisabled();
  await expect(commissioned.getByLabel("Server host-a", { exact: true })).toBeDisabled();
  await commissioned.getByLabel("CPU ceiling (millicores)").fill("1500");
  await commissioned.getByLabel("Disk ceiling (MiB)").fill("8192");
  await commissioned.getByRole("button", {name:"Add scaling group", exact:true}).click();
  const nested = policy.getByRole("group", {name:"Group 2", exact:true});
  await nested.getByLabel("Group name", {exact:true}).fill("Build queue");
  await nested.getByLabel("Server host-a", {exact:true}).check();
  await nested.getByLabel(/^Pool [0-9a-f]/).first().check();
  await nested.getByLabel("Runner slot ceiling", {exact:true}).fill("1");
  await policy.getByLabel("Separate management token").fill(fixture.write);
  await submit(operator, policy.getByRole("button", { name: "Save capacity policy", exact: true }), 200);
  await expect(policy.getByLabel("Separate management token")).toHaveValue("");
  const reload = operator.waitForResponse(response => new URL(response.url()).pathname === "/admin/api/v1/broker-policy" && response.request().method() === "GET");
  await policy.getByRole("button", { name: "Reload policy (discard edits)", exact: true }).click();
  expect((await (await reload).json()).policy.groups[0].limit.disk_mib).toBe(8192);
  await expect(commissioned.getByLabel("Disk ceiling (MiB)")).toHaveValue("8192");

  await expect(nested.getByLabel("Group name",{exact:true})).toHaveValue("Build queue");
  await expect(nested.getByLabel(/^Pool [0-9a-f]/).first()).toBeChecked();
  await expect(nested.getByLabel("Runner slot ceiling",{exact:true})).toHaveValue("1");

  // A browser with both credentials still cannot commission a new group by
  // submitting a draft to the policy endpoint.
  const uncommissioned = await operator.evaluate(async ({ read, write }) => {
    const headers = { Authorization: `Bearer ${read}` };
    const [overview, saved] = await Promise.all(["overview", "broker-policy"].map(path =>
      fetch(`/admin/api/v1/${path}`, { headers, credentials: "omit", redirect: "error" }).then(res => res.json())));
    saved.policy.groups.push({ id: crypto.randomUUID(), name: "Browser standby group", hosts: ["host-a"], repositories: [], pools: [],
      limit: { cpu_millis: 0, ram_mib: 0, disk_mib: 0, runners: 0 } });
    const id = Array.from(crypto.getRandomValues(new Uint8Array(32)), byte => byte.toString(16).padStart(2, "0")).join("");
    const response = await fetch("/admin/api/v1/fleet-policy", {
      method: "POST", mode: "same-origin", credentials: "same-origin", redirect: "error",
      headers: { Authorization: `Bearer ${write}`, "Content-Type": "application/json" },
      body: JSON.stringify({ generation: overview.fleet_policy_generation, operation_id: id, policy: saved.policy }),
    });
    return response.status;
  }, { read: fixture.read, write: fixture.write });
  expect(uncommissioned).toBe(422);
  await operatorContext.close();
} finally {
  await browser.close();
}

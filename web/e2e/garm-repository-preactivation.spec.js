import { expect } from "@playwright/test";
import { test } from "./fixtures.js";

test("configured preactivation is manual and cannot activate or resolve an uncertain operation", async ({page}) => {
  const garm = "/admin/api/v1/garm";
  const path = garm + "/repository-preactivation-review";
  const token = "a".repeat(64);
  const snapshot = {settings_available:false,writes_enabled:false,write_blocked:false,history:[],
    history_truncated:false,settings:{writes_enabled:false,pools:[],repositories:[]}};
  let reviews = 0, mutations = 0, configPresent = false, held = false, fail = false;
  await page.route("**/admin/api/v1/garm**",route=>{
    const req = route.request();
    const url = new URL(req.url());
    if (req.method() !== "GET") { mutations++; return route.abort(); }
    if (url.pathname === garm) {
      const value = {...snapshot};
      if (configPresent) value.repository_preactivation_review_available = true;
      if (held) Object.assign(value,{write_blocked:true,pending:{request_id:"held-original",kind:"repository",target:"outside current scope",
        started_at:"2026-11-25T10:00:00Z",state:"unknown",resolution_available:false,registration_origin_recovery:"recent_history_ack_not_recorded"}});
      return route.fulfill({status:200,json:value});
    }
    expect(url.pathname).toBe(path);
    expect(url.search).toBe("");
    expect(req.headers().authorization).toBe("Bearer " + token);
    expect(req.postData()).toBeNull();
    reviews++;
    if(fail) return route.fulfill({status:503,json:{error:"private backend detail"}});
    return route.fulfill({status:200,json:{registration_acknowledged:true,pool_disabled:true,
      activation_allowed:false,pool_observed_at:"2026-11-25T10:00:00.123456789Z"}});
  });
  await page.goto("/");
  await page.getByLabel("Admin read token").fill(token);
  await page.getByRole("button",{name:"Connect read-only"}).click();
  await page.getByRole("button",{name:"Load Garm settings"}).click();
  await expect(page.getByText("Remote settings are unavailable.",{exact:false})).toBeVisible();
  const review = page.getByRole("button",{name:"Review configured repository and pool"});
  await expect(review).toHaveCount(0);
  configPresent = true;
  await page.getByRole("button",{name:"Refresh Garm settings",exact:true}).click();
  await expect(review).toBeVisible();
  expect(reviews).toBe(0);
  await review.click();
  await expect(page.getByText("Activation is not authorized.",{exact:false})).toBeVisible();
  expect(reviews).toBe(1);
  fail = true;
  await review.click();
  await expect(page.getByText("No changes were made.",{exact:false})).toBeVisible();
  await expect(page.getByText("Activation is not authorized.",{exact:false})).toHaveCount(0);
  await expect(page.getByText("private backend detail")).toHaveCount(0);
  held = true;
  await page.getByRole("button",{name:"Refresh Garm settings",exact:true}).click();
  await expect(page.getByText("A durable pending or unknown operation blocks Garm writes.",{exact:false})).toBeVisible();
  await expect(review).toHaveCount(0);
  await expect(page.getByRole("button",{name:"Resolve pending write"})).toHaveCount(0);
  expect(mutations).toBe(0);
});

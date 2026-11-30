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

for (const [existing, interrupted] of [[false,false], [true,false], [false,true]]) {
test(`${interrupted ? "After a committed membership and interrupted journal write: " : ""}operator reviews, ${existing ? "selects an existing" : "creates a"} disabled stock pool, and stages its budget without enabling placement`,async({page})=>{
  // The Go route's token, stock wire, and SQLite policy are covered separately.
  // Intercept only the deterministic write acknowledgement to exercise the UI.
  const actions=[];
  const repo="11111111-1111-4111-8111-111111111111";
  const pool="22222222-2222-4222-8222-222222222222";
  const group="33333333-3333-4333-8333-333333333333";
  const rev="e".repeat(64);
  const github_id="9007199254740993";
  const initial=page.waitForResponse(response=>response.url().endsWith("/admin/api/v1/overview")&&response.request().method()==="GET"&&response.ok());
  await page.goto("/");
  await page.getByLabel("Admin read token").fill("a".repeat(64));
  await page.getByRole("button",{name:"Connect read-only"}).click();
  const base=await (await initial).json();
  await page.route("**/admin/api/v1/overview",route=>route.fulfill({status:200,json:{...base,repository_enrollment_available:true}}));
  await page.route("**/admin/api/v1/repository-enrollment",async route=>{
    const req=route.request();
    const v=req.postDataJSON();
    expect(req.method()).toBe("POST");
    expect(await req.headerValue("authorization")).toBe("Bearer "+"b".repeat(64));
    expect(v.github_id).toBe(github_id);
    actions.push(v.action);
    if(v.action==="review"){
      await route.fulfill({json:{github_id,github_owner_id:"72",owner:"demo",name:"new-project",revision:rev,registration_readiness:existing?"recorded":"ready",pool_staging_available:true,group_id:group,budget_policy_revision:6,...(existing?{existing_pool_id:pool}:{})}});
      return;
    }
    expect(v.revision).toBe(rev);
    if(v.action==="inspect_stage"){await route.fulfill({json:{github_id,repository_id:repo,pool_id:pool,group_id:group,active:false,policy_member:interrupted,promotion_adapter_available:!existing,staged_policy_revision:6,budget_policy_revision:8}});return;}
    if(v.action==="review_promotion"||v.action==="promote"){
      expect(existing).toBe(false);
      if(v.action==="promote")expect(v.promotion_revision).toBe("f".repeat(64));
      await route.fulfill({json:{github_id,repository_id:repo,pool_id:pool,group_id:group,active:false,recovered_membership:interrupted,promotion_revision:"f".repeat(64),budget_attached:v.action==="promote",max_runners:2,budget_policy_revision:v.action==="promote"?9:8}});return;
    }
    if(v.action==="attach")expect(v.budget_policy_revision).toBe(6);
    const stage=v.action==="stage"||v.action==="attach";
    await route.fulfill({json:{github_id,repository_id:repo,registered:true,pool_staged:stage,budget_staged:v.action==="attach",budget_attached:false,active:false,immutable_binding:false,...(stage?{pool_id:pool,group_id:group,...(existing?{existing_pool:true}:{})}:{})}});
  });
  await page.getByRole("button",{name:"Refresh snapshot",exact:true}).click();
  const panel=page.getByRole("region",{name:"GitHub repository onboarding"});
  await panel.getByRole("button",{name:"Discover GitHub repositories"}).click();
  await panel.getByRole("combobox").selectOption(github_id);
  await panel.getByRole("button",{name:"Verify current repository access"}).click();
  await expect(panel).toContainText("Verified repository and owner ID 72");
  async function confirm(button){
    await panel.getByLabel("Separate management token").fill("b".repeat(64));
    await panel.getByRole("button",{name:button}).click();
    await expect(panel.getByLabel("Separate management token")).toHaveValue("");
  }
  await confirm("Review GARM registration");
  await expect(panel).toContainText("Reviewed target");
  if(existing){
    await expect(panel).toContainText("Approved existing disabled pool: "+pool);
    await expect(panel.getByRole("button",{name:"Confirm stock GARM registration"})).toHaveCount(0);
  }
  await confirm(existing?"Verify recorded GARM registration":"Confirm stock GARM registration");
  await expect(panel).toContainText("No pool staged");
  await confirm(existing?"Stage approved existing pool":"Stage disabled pool");
  await expect(panel).toContainText(pool);
  await confirm("Stage group membership "+group);
  await expect(panel).toContainText("Budget membership staged. Live policy unchanged.");
  await expect(panel).toContainText("No runners activated.");
  await confirm("Check saved stage and current membership");
  await expect(panel).toContainText("Staged at policy revision 6; current revision 8.");
  if(existing){
    await expect(panel).toContainText("No qualified promotion adapter is installed.");
    await expect(panel.getByRole("button",{name:"Review previously staged membership for promotion"})).toHaveCount(0);
  }else{
    await confirm(interrupted?"Review saved membership receipt":"Review previously staged membership for promotion");
    await expect(panel).toContainText("Maximum 2 runners, weight 1");
    await confirm(interrupted?"Resume pending enable journal without changing membership":"Confirm group membership");
    await expect(panel).toContainText("Group membership recorded.");
  }
  expect(actions).toEqual(["review",existing?"recover":"register","stage","attach","inspect_stage",...(existing?[]:["review_promotion","promote"])]);
});
}

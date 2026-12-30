import {test} from "./fixtures.js";
import {expect} from "@playwright/test";

test("queue focus survives return and a revoked refresh clears details",async ({page})=>{
  const valid_until=new Date(Date.now()+60000).toISOString();
  const key={workflow:"41",job:"55",attempt:"1",run:"9"};
  const view={role:"developer",generation:1,revision:3,scope:"repository/synthetic",
    history:[],charged:{runners:2,cpu_millis:20,ram_mib:30},pools:[{pool:"synthetic",held:1}]};
  let denied=false,gone=false;
  await page.route("**/admin/api/v1/**",route=>{
    const path=new URL(route.request().url()).pathname;
    if(path.endsWith("/control-capabilities"))return route.fulfill({json:{
      version:1,site:"fixture",generation:1,revision:1,role:view.role,
      observed_at:new Date().toISOString(),valid_until,items:[{id:"team",state:"ready",valid_until}]
    }});
    if(path.endsWith("/team"))return route.fulfill(denied?{status:403}:{json:view});
    if(path.endsWith("/team-waiting")){
      if(route.request().method()==="GET")return route.fulfill({json:{valid_until,jobs:[key]}});
      return route.fulfill(gone?{status:404}:{json:{valid_until,key,state:"waiting",observed_at:new Date().toISOString()}});
    }
    return route.abort();
  });
  await page.goto("/#team");
  await page.getByText("Read current access",{exact:true}).click();
  const queue=page.getByText("Read repository queue");
  await queue.click();
  const filter=page.getByLabel("Filter by workflow");
  await filter.fill("41");
  const job=page.getByText("Why is job 55 waiting?");
  await job.press("Enter");
  await page.getByRole("button",{name:"Responsible team"}).press("Enter");
  await expect(page.getByRole("region",{name:"Responsible team"})).toBeFocused();
  await page.getByText("Return to job",{exact:true}).press("Enter");
  await page.getByText("Return to waiting jobs").press("Enter");
  await expect(job).toBeFocused();
  await expect(filter).toHaveValue("41");
  gone=true;
  await job.press("Enter");
  await expect(queue).toBeFocused();
  await expect(job).toHaveCount(0);
  await queue.click();
  await expect(job).toBeVisible();
  denied=true;
  await job.press("Enter");
  await expect(page.getByRole("status")).toContainText("Access changed");
  await expect(page.locator("body")).not.toContainText("synthetic");
  await expect(filter).toHaveCount(0);
});

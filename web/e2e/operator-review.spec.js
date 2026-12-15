import { test } from "./fixtures.js";
import { expect } from "@playwright/test";

test("operator review across fleet and narrow screens", async ({page}) => {
  const capture=process.env.OPERATOR_REVIEW;
  const errors=[];
  page.on("pageerror",e=>errors.push(e.message));
  let archived=false;
  const repos=["compiler","console","sdk"].map((name,i)=>({name,id:String(i+11),owner:"fixture",owner_id:"5"}));
  await page.route("**/admin/api/v1/github-repository-catalog**",route=>{
    const repo=repos.find(r=>route.request().url().endsWith("/"+r.id));
    return route.fulfill({json:{registration_available:false,...(repo?{repository:repo,archived:archived && repo.id==="12",disabled:false}:{repositories:repos})}});
  });
  await page.route("**/admin/api/v1/ci-health", route=>{
    const at = new Date().toISOString();
    const span = seconds => ({basis:"observed_endpoints",nanoseconds:String(seconds*1e9)});
    return route.fulfill({json:{state:"observed",observed_at:at,coverage:"observed_subset",timing:{attempts:
      repos.map(({id},i)=>({source:"fixture",repository_id:id,workflow_id:String(i+1),run_id:id,attempt:"1",observed_at:at,status:"completed",
        jobs:[{id,status:"completed",conclusion:["success","failure","cancelled"][i],steps:[],execution:span(150+i*100),queue:span(i+2)}]}))}}});
  });
  await page.addInitScript(()=>{
    const fetch=window.fetch.bind(window);
    window.fetch=async (...args)=>{
    const response=await fetch(...args);
    if(!response.url.endsWith("/admin/api/v1/overview"))return response;
    const data=await response.json();
    data.repository_catalog_available=true;
    data.ci_health_available=true;
    data.hosts.push({...data.hosts[0],id:"host-b",allocated:{...data.hosts[0].allocated,cpu_millis:0,ram_mib:0,disk_mib:0,runners:0}});
    return Response.json(data);
    };
  });
  await page.goto("/");
  await page.getByLabel("Admin read token").fill("a".repeat(64));
  await page.getByRole("button",{name:"Connect read-only"}).click();
  await expect(page.getByRole("heading",{name:"Allocation overview"})).toBeVisible();
  await page.getByText("Load repository catalog").click();
  await expect(page.getByText(/3 repositories observed/)).toBeVisible();
  for(const r of repos.slice(0,2))await page.getByRole("checkbox",{name:"fixture/"+r.name}).check();
  await page.getByRole("button",{name:"Check and add selected (2)"}).click();
  await expect(page.getByRole("heading",{name:"Onboarding checklist (2)"})).toBeVisible();
  await page.getByRole("button",{name:"Load timing snapshot"}).click();
  await expect(page.getByRole("table",{name:"Filtered workload comparison"})).toContainText("fixture:11:1");
  const download = page.waitForEvent("download");
  await page.getByText("Export filtered jobs (JSON)").click();
  expect((await download).suggestedFilename()).toBe("filtered-jobs.json");
  for(const [width,height] of [[1440,960],[390,844]]){
    await page.setViewportSize({width,height});
    for(const id of ["overview","servers","github-repository-catalog","commissioning","analytics"]){
      await page.locator("#"+id).first().evaluate(node=>node.scrollIntoView());
      if(capture)await page.screenshot({path:capture+"-"+id+"-"+width+".png"});
    }
  }
  archived=true;
  await page.getByText("Refresh repository catalog").click();
  await expect(page.getByText("Onboarding checklist (2)")).toHaveCount(0);
  for(const r of repos.slice(0,2))await page.getByRole("checkbox",{name:"fixture/"+r.name}).check();
  await page.getByRole("button",{name:"Check and add selected (2)"}).click();
  await expect(page.getByText(/Blocked after identity or access checks/)).toContainText("fixture/console");
  await expect(page.getByRole("region",{name:"Repository onboarding checklist"})).not.toContainText("fixture/console");
  await expect(page.getByRole("heading",{name:"Onboarding checklist (1)"})).toBeVisible();
  expect(errors).toEqual([]);
});

import {test} from "./fixtures.js";
import {expect} from "@playwright/test";

test("queue focus survives return and a revoked refresh clears details",async ({page})=>{
  const now=Date.now();
  await page.clock.install({time:new Date(now)});

  const valid_until=new Date(now+60000).toISOString();
  const detailUntil=new Date(now+10000).toISOString();
  const key={workflow:"41",job:"55",attempt:"1",run:"9"};
  const view={role:"developer",generation:1,revision:3,scope:"repository/synthetic",
    history:[],charged:{runners:2,cpu_millis:20,ram_mib:30},pools:[{pool:"synthetic",held:1,charged:{runners:2}}]};
  let denied=false,gone=false;
  await page.route("**/admin/api/v1/**",route=>{
    const path=new URL(route.request().url()).pathname;
    if(path.endsWith("/control-capabilities"))return route.fulfill({json:{
      version:1,site:"fixture",generation:1,revision:1,role:view.role,
      observed_at:new Date(now).toISOString(),valid_until,items:[{id:"team",state:"ready",valid_until}]
    }});
    if(path.endsWith("/team"))return route.fulfill(denied?{status:403}:{json:view});
    if(path.endsWith("/team-waiting")){
      if(route.request().method()==="GET")return route.fulfill({json:{valid_until,jobs:[key]}});
      return route.fulfill(gone?{status:404}:{json:{valid_until:detailUntil,key,state:"waiting",observed_at:new Date().toISOString()}});
    }
    return route.abort();
  });
  await page.goto("/#team");
  await expect(page.getByText("Read current access",{exact:true})).toBeVisible();
  await page.clock.pauseAt(new Date(now+5000));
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
  await job.press("Enter");
  await page.getByRole("button",{name:"Responsible team"}).press("Enter");
  await expect(page.getByRole("region",{name:"Responsible team"})).toBeFocused();
  await page.clock.fastForward(6000);
  await expect(page.getByRole("region",{name:"Responsible team"})).toHaveCount(0);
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
  await expect(page.getByRole("status").filter({hasText:"Access changed"})).toBeVisible();
  await expect(page.locator("body")).not.toContainText("synthetic");
  await expect(filter).toHaveCount(0);
});

for(const role of ["fleet_admin","developer"]){
  test(role+" support copy and download contain exactly the reviewed totals",async ({page})=>{
    const valid_until=new Date(Date.now()+120000).toISOString();
    const view={role,generation:1,revision:3,policy_revision:1,scope:"repository/private-name",
      policy:{grants:[]},history:[],charged:{runners:2,cpu_millis:20,ram_mib:30},
      pools:[{pool:"private-pool",held:1,charged:{runners:2}}]};
    let hold=false;
    const started=Promise.withResolvers(),release=Promise.withResolvers();
    await page.addInitScript(()=>{
      Object.defineProperty(navigator,"clipboard",{value:{
        writeText:async text=>{window.reviewedCopy=text;}
      }});
    });
    await page.route("**/admin/api/v1/**",async route=>{
      expect(route.request().method()).toBe("GET");
      const path=new URL(route.request().url()).pathname;
      if(path.endsWith("/control-capabilities"))return route.fulfill({json:{
        version:1,site:"example",generation:1,revision:1,role:role==="fleet_admin"?"fleet_operator":role,
        observed_at:new Date().toISOString(),valid_until,items:[{id:"team",state:"ready",valid_until}]
      }});
      if(!path.endsWith("/team"))return route.abort();
      if(hold){
        started.resolve();
        await release.promise;
        return route.fulfill({json:{...view,scope:"repository/other",revision:4}});
      }
      return route.fulfill({json:view});
    });
    await page.goto("/#team");
    if(role==="fleet_admin")await page.getByLabel(/Management token/).fill("a".repeat(64));
    await page.getByText("Read current access",{exact:true}).click();
    const expected={version:1,usage:{slots:2,cpuMillis:20,memoryMiB:30,diskMiB:0},unresolvedOrRetiring:1};
    async function review(){
      await page.getByText("Prepare support evidence",{exact:true}).click();
      await page.getByLabel("Charged resources").check();
      await expect(page.locator("details[open] pre")).toHaveText(JSON.stringify(expected,null,2));
    }
    await review();
    await page.getByText("Copy reviewed totals").click();
    await expect(page.getByText("Reviewed totals prepared.")).toBeVisible();
    expect(await page.evaluate(()=>window.reviewedCopy)).toBe(JSON.stringify(expected,null,2));
    await review();
    const download=page.waitForEvent("download");
    await page.getByText("Download reviewed totals").click();
    const chunks=[];
    for await(const chunk of await (await download).createReadStream())chunks.push(chunk);
    expect(JSON.parse(Buffer.concat(chunks).toString())).toEqual(expected);

    await review();
    if(role==="fleet_admin")await page.getByText("Add grant",{exact:false}).click();
    await page.evaluate(()=>{delete window.reviewedCopy});
    hold=true;
    await page.getByText("Copy reviewed totals").click();
    await started.promise;
    try{
      await expect(page.getByText("Prepare support evidence")).toHaveCount(0);
      await expect(page.getByLabel("Verified client leaf SHA-256")).toHaveCount(0);
      await expect(page.locator("body")).not.toContainText("private-pool");
    }finally{release.resolve()}
    await expect(page.getByRole("status").filter({hasText:"Access changed"})).toBeVisible();
    expect(await page.evaluate(()=>window.reviewedCopy)).toBeUndefined();
    await expect(page.locator("body")).not.toContainText("repository/other");
  });
}

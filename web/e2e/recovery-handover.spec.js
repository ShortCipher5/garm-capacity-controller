import { test } from "./fixtures.js";
import { expect } from "@playwright/test";

test("recovery rejects a moved handover and reads back an uncertain original",async({page})=>{
  const expiry=new Date(Date.now()+600000).toISOString();
  const reference="a".repeat(64);
  let revision="b".repeat(64),original="",confirmed=false,starts=0;
  await page.route("**/admin/api/v1/control-capabilities",route=>route.fulfill({json:{
    version:1,role:"fleet_admin",site:"fixture",generation:1,revision,
    observed_at:new Date().toISOString(),valid_until:expiry,
    items:[{id:"recovery-plan",state:"ready",valid_until:expiry}]
  }}));
  await page.route("**/admin/api/v1/runner-recovery",route=>{
    const cmd=route.request().postDataJSON();
    if(cmd?.action==="start"){
      original=cmd.operation;starts++;
      return route.abort();
    }
    if(cmd?.action==="readback")expect(cmd.operation).toBe(original);
    return route.fulfill({json:{enabled:true,view:{
      revision,generation:1,total:1,offset:0,unmatched:0,jobs:[],history:[],
      receipt:cmd?.action==="readback"&&confirmed?{revision:original,state:"queued",result:"Original recorded"}:undefined,
      evidence:[{reference,inventory_status:"expired",authority:"Host owner",request:"Check original."}],
      candidates:[{host:"synthetic",kind:"reservation",charge:"first",stage:"completed",owner:"Host owner",review:"c".repeat(64),allocation:"d".repeat(64)}]
    }}});
  });
  await page.goto("/#recovery");
  await page.getByLabel("Management token with enrolled operator certificate").fill("synthetic");
  const refresh=page.getByRole("button",{name:"Refresh from writer"});
  await refresh.click();
  await page.getByLabel("Handover file").setInputFiles({
    name:"handover.json",mimeType:"application/json",
    buffer:Buffer.from(JSON.stringify({version:1,revision,offset:0,order:[reference]}))
  });
  revision="e".repeat(64);
  await page.getByRole("button",{name:"Recheck and restore order"}).click();
  await expect(page.getByText(/Ledger changed/)).toBeVisible();
  const summary=page.locator("summary").first();
  await summary.click();
  const authorize=page.getByRole("button",{name:"Authorize original owner to finish retirement"});
  await authorize.click();
  await expect(page.getByText(/No confirmation/)).toBeVisible();
  await refresh.click();
  await summary.click();
  await expect(authorize).toBeDisabled();
  confirmed=true;
  await refresh.click();
  await expect(page.getByText(/Original recorded/)).toBeVisible();
  expect(starts).toBe(1);
});

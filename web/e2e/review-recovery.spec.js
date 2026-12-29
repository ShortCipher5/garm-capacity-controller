import {test,expect} from "@playwright/test";

for (const feature of ["maintenance","team"]) {
  test(feature+" requires fresh access after hiding a pending write",async ({page})=>{
    const generation=2;
    const writes=[];
    const delayed=Promise.withResolvers();
    await page.route("**/admin/api/v1/control-capabilities",route=>{
      const valid_until=new Date(Date.now()+60000).toISOString();
      return route.fulfill({json:{version:1,site:"fixture",generation,revision:"test",
        role:"fleet_operator",observed_at:new Date().toISOString(),valid_until,
        items:[{id:feature,state:"ready",valid_until}]}});
    });
    await page.route("**/admin/api/v1/"+feature,async route=>{
      const req=route.request();
      const view={generation,modes:{alpha:"enabled",beta:"enabled"},current:{}};
      if(req.method()==="GET")return route.fulfill({json:feature==="maintenance"?{view}:{
        generation,revision:1,role:"fleet_admin",policy:{grants:[]},history:[],pools:[],charged:{}}});
      const body=req.postDataJSON();
      if(body.action==="preview")return route.fulfill({json:{view:{...view,preview:{...body,review:"approved"}}}});
      if(feature==="team"&&!body.review)return route.fulfill({json:{operation:body.operation,review:"approved"}});
      writes.push(body);
      await delayed.promise;
      await route.fulfill({json:{committed:true,operation:body.operation,view}});
    });
    await page.goto("/#"+feature);
    const token=page.getByLabel(/Management token/);
    const connect=page.getByRole("button",{name:feature==="team"?"Read current access":"Refresh from writer"});
    await token.fill("fixture");
    await connect.click();
    if(feature==="maintenance"){
      const host=page.getByLabel(/alpha/), alternate=page.getByLabel(/beta/);
      const from=page.locator('[name="start"]'), until=page.locator('[name="end"]');
      await host.check();
      await from.fill("2030-01-10T10:00");
      await until.fill("2030-01-11T10:00");
      await page.getByText("Preview impact").click();
      await expect(page.getByText("Approve and pause alpha")).toBeVisible();
      for(const control of [host,alternate,from,until])await expect(control).toBeDisabled();
      await page.getByText("Edit hosts or window").click();
      await expect(page.getByText(/Approve and pause/)).toHaveCount(0);
      await host.uncheck();
      await alternate.check();
      await from.fill("2030-01-10T11:00");
      await until.fill("2030-01-11T11:00");
      expect(writes).toHaveLength(0);
      await page.getByText("Preview impact").click();
      await page.getByText("Approve and pause beta").click();
    }else{
      await page.getByText("Review replacement").click();
      await page.getByText("Confirm reviewed change").click();
    }
    await expect.poll(()=>writes.length).toBe(1);
    if(feature==="maintenance")expect(writes[0].hosts).toEqual(["beta"]);
    await page.evaluate(()=>{
      Object.defineProperty(document,"hidden",{configurable:true,value:true});
      document.dispatchEvent(new Event("visibilitychange"));
      delete document.hidden;
      document.dispatchEvent(new Event("visibilitychange"));
    });
    delayed.resolve();
    await expect(token).toHaveValue("");
    await expect(page.getByText(writes[0].operation,{exact:false})).toHaveCount(0);
    await token.fill("fixture");
    await connect.click();
    await expect(page.getByText(/Previous response lost/)).toContainText(writes[0].operation);
    expect(writes).toHaveLength(1);
  });
}

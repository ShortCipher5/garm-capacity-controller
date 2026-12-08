import {expect} from "@playwright/test";
import {test} from "./fixtures.js";

test("a known acknowledgement is only confirmed by one explicit operator action, never by refresh",async({page})=>{
  const id="9af2a305-ee23-8426-b0cb-efbb58f1b5c8", route="/admin/api/v1/garm/repository-original-ack-readback";
  const management="c".repeat(64), read="a".repeat(64);
  let saved=false, matched=false, count=0;
  await page.route("**/admin/api/v1/garm**", routing=>{
    const request=routing.request(), path=new URL(request.url()).pathname;
    if (path===route) {
      count++;
      expect(request.method()).toBe("POST");
      expect(request.headers().authorization).toBe("Bearer "+management);
      expect(request.headers()["if-match"]).toBe('"'+id+'"');
      expect(request.postData()).toBeNull();
      if (!matched) return routing.fulfill({status:503,json:{error:"private source response"}});
      saved=true;
      return routing.fulfill({status:200,json:{recorded_original_ack_readback:true,activation_allowed:false}});
    }
    expect(path).toBe("/admin/api/v1/garm");
    expect(request.method()).toBe("GET");
    expect(request.headers().authorization).toBe("Bearer "+read);
    const state={settings_available:true,writes_enabled:false,write_blocked:!saved,history_truncated:false,history:[],
      settings:{writes_enabled:false,pools:[],repositories:[]}};
    if (!saved) state.pending={request_id:id,kind:"repository",state:"unknown",target:"outside current scope",
      started_at:"2026-11-25T10:00:00Z",resolution_available:false,
      registration_origin_recovery:"recent_history_ack_readback_unconfirmed",original_ack_readback_available:true};
    return routing.fulfill({status:200,json:state});
  });
  await page.goto("/");
  await page.getByLabel("Admin read token").fill(read);
  await page.getByRole("button",{name:"Connect read-only"}).click();
  await page.getByRole("button",{name:"Load Garm settings"}).click();
  const recover=page.getByRole("button",{name:"Verify original registration readback"});
  const credential=page.getByLabel("Registration readback management token");
  await expect(recover).toBeEnabled();
  expect(count).toBe(0);
  await credential.fill(management);
  await recover.click();
  await expect(page.getByText("Local recovery result not confirmed. Refresh journal status.",{exact:true})).toBeVisible();
  await expect(recover).toBeDisabled();
  await expect(credential).toHaveValue("");
  await expect(page.getByText("private source response")).toHaveCount(0);
  expect(count).toBe(1);
  await page.getByRole("button",{name:"Discard draft and refresh Garm settings",exact:true}).click();
  await expect(recover).toBeEnabled();
  expect(count).toBe(1);
  matched=true;
  await credential.fill(management);
  await recover.click();
  await expect(page.getByText("Original acknowledgement readback recorded in the local journal. No upstream settings changed.",{exact:true})).toBeVisible();
  await expect(recover).toHaveCount(0);
  await expect(page.getByRole("button",{name:"Resolve pending write"})).toHaveCount(0);
  expect(count).toBe(2);
});

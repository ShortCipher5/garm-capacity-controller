import {expect} from "@playwright/test";
import {test} from "./fixtures.js";

const token = "d".repeat(64);
const digest = "b".repeat(64);
const target = {target_id:"testhost", address:"192.0.2.20", port:22, admin_user:"setup",
  host_key:"ssh-ed25519 fixture-public", admin_key_fingerprint:"SHA256:fixture", recipe_sha256:"a".repeat(64)};
async function open(page) {
  await page.goto("/");
  await page.getByLabel("Admin read token").fill("a".repeat(64));
  await page.getByRole("button",{name:"Connect read-only"}).click();
  await page.getByRole("link",{name:"Servers",exact:true}).click();
  await page.locator("#ssh-target-registration > summary").click();
  const panel=page.getByRole("region",{name:"Install or configure Incus"});
  await panel.getByLabel("Incus setup token").fill(token);
  await panel.getByRole("button",{name:"Load targets and installation status"}).click();
  await panel.getByLabel("Incus setup target").selectOption("testhost");
  await expect(panel.getByLabel("Incus setup token")).toHaveValue("");
  return panel;
}
async function inspect(panel) {
  await panel.getByLabel("Incus setup token").fill(token);
  await panel.getByRole("button",{name:"Inspect host without installing"}).click();
  await expect(panel.getByLabel("Incus setup token")).toHaveValue("");
}

test("Add Server reviews the package and never replays a lost installation reply",async({page})=>{
  const calls=[];
  await page.route("**/admin/api/v1/incus-setup",async route=>{
    expect(route.request().headers().authorization).toBe("Bearer "+token);
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[target]}});
    const body=route.request().postDataJSON();calls.push(body);
    if(body.action==="apply")return route.abort();
    return route.fulfill({json:{target_id:target.target_id,review_digest:digest,
      report:{outcome:"observed",state:"missing",server_version:"6.0.4+deb13u1",placement_eligible:false}}});
  });
  const panel=await open(page);
  await inspect(panel);
  await expect(panel.getByText(/Debian package candidate: 6\.0\.4/)).toBeVisible();
  const apply=panel.getByRole("button",{name:"Apply reviewed Incus setup"});
  await expect(panel.getByText(/Fixed recipe:/)).toContainText("apt-get install incus=6.0.4+deb13u1");
  await expect(apply).toBeDisabled();
  await panel.getByRole("checkbox").check();
  await panel.getByLabel("Incus setup token").fill(token);
  await apply.click();
  await expect(panel.getByRole("status")).toContainText("Outcome unknown");
  await expect(panel.getByText(/Last installation: Held/)).toBeVisible();
  await expect(apply).toHaveCount(0);
  await inspect(panel);
  await expect(panel.getByRole("heading",{name:"Read-only host observation"})).toBeVisible();
  await expect(apply).toHaveCount(0);
  expect(calls).toEqual([{target_id:"testhost",action:"inspect"},
    {target_id:"testhost",action:"apply",review_digest:digest,confirm_install:true},
    {target_id:"testhost",action:"inspect"}]);
});

test("Add Server does not offer minimal initialization without the installed bridge prerequisite",async({page})=>{
  let observed=0;
  await page.route("**/admin/api/v1/incus-setup",async route=>{
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[target]}});
    expect(route.request().postDataJSON().action).toBe("inspect");
    const count=observed++;
    const blocked=count<2;
    const bridge_apt_hint=count===0?{status:"unverified_local_candidate",version:"2.91-1+deb13u2",architecture:"amd64"}
      :count===1?{status:"additional_changes_require_review"}:undefined;
    return route.fulfill({json:{target_id:target.target_id,review_digest:blocked?"":digest,
      report:{outcome:"observed",state:blocked?"pristine_missing_dnsmasq":"pristine",
        server_version:"6.0.4",placement_eligible:false,bridge_apt_hint}}});
  });
  const panel=await open(page);
  await inspect(panel);
  await expect(panel.getByText(/needs dnsmasq/)).toContainText("Incus is installed but unconfigured");
  await expect(panel.getByText(/Install-plan preview/)).toContainText("not approved, not installed, not verified");
  await expect(panel.getByText(/Install-plan preview/)).toContainText("dnsmasq-base 2.91-1+deb13u2 (amd64)");
  await expect(panel.getByText(/Install-plan preview/)).toContainText("to satisfy the missing bridge prerequisite");
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
  await inspect(panel);
  await expect(panel.getByText(/No install-plan preview: local APT did not resolve this as exactly one new install/)).toBeVisible();
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
  await inspect(panel);
  await expect(panel.getByRole("heading",{name:"Changes awaiting approval"})).toBeVisible();
  const plan=panel.getByText(/Fixed recipe:/);
  await expect(plan).toContainText("incus admin init --minimal");
  await expect(plan).toContainText("runs only while pristine");
  await expect(plan).not.toContainText("apt-get install");
  await expect(panel.getByText(/Install-plan preview/)).toHaveCount(0);
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toBeDisabled();
  expect(observed).toBe(3);
});

test("Add Server explains blocked existing hosts without offering a guessed install",async({page})=>{
  const observations=[
    {state:"manual_review",server_version:"6.0.4"},
    {state:"unsupported"},
    {state:"pristine_missing_dnsmasq",server_version:"6.0.4",bridge_apt_hint:{status:"local_metadata_unavailable"}},
  ];
  let observed=0;
  await page.route("**/admin/api/v1/incus-setup",async route=>{
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[target]}});
    expect(route.request().postDataJSON().action).toBe("inspect");
    const report=observations[observed++];
    return route.fulfill({json:{target_id:target.target_id,review_digest:"",
      report:{outcome:"observed",placement_eligible:false,...report}}});
  });
  const panel=await open(page);
  await inspect(panel);
  await expect(panel.getByText(/Existing or partial host state was detected/)).toBeVisible();
  await expect(panel.getByText(/Install-plan preview/)).toHaveCount(0);
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
  await inspect(panel);
  await expect(panel.getByText(/outside this recipe/)).toBeVisible();
  await expect(panel.getByText(/Install-plan preview/)).toHaveCount(0);
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
  await inspect(panel);
  await expect(panel.getByText(/No install-plan preview: a comparable candidate could not be read/)).toBeVisible();
  await expect(panel.getByText(/not approved, not installed, not verified/)).toHaveCount(0);
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
  expect(observed).toBe(3);
});

test("Add Server preserves an existing Incus and distinguishes a matched connector from placement",async({page})=>{
  await page.route("**/admin/api/v1/incus-setup",async route=>{
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[{...target,connector_profile:"fixture-project"}]}});
    expect(route.request().postDataJSON().action).toBe("inspect");
    return route.fulfill({json:{target_id:target.target_id,review_digest:"",
      connector_route:"authenticated_same_daemon",connector_profile:"fixture-project",report:{
        outcome:"observed",state:"configured",server_version:"7.0.2",placement_eligible:false}}});
  });
  const panel=await open(page);
  await inspect(panel);
  await expect(panel.getByText(/Preserve this installation/)).toBeVisible();
  await expect(panel.getByText(/authenticated and matched to this server via fixture-project/)).toBeVisible();
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
});

test("Add Server distinguishes a reported setup workflow from absent authority and actions",async({page})=>{
  const calls=[];
  await page.route("**/admin/api/v1/incus-setup",async route=>{
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[{...target,last_attempt:{status:"changed"}}]}});
    calls.push(route.request().postDataJSON());
    return route.fulfill({json:{target_id:target.target_id,review_digest:"",workflow:{
      verify:{state:"verified",detail:"Never expose raw command output"},
      prerequisites:{state:"review_required"},
      enrollment:{state:"held"},
      linkage:{state:"not-a-known-state"}
    },report:{outcome:"observed",state:"configured",root_storage_driver:"zfs",placement_eligible:false}}});
  });
  const panel=await open(page);
  await expect(panel.getByText(/Stopped — the host changed since review/)).toBeVisible();
  await inspect(panel);
  const progress=panel.locator("dl").filter({has:page.getByRole("term").filter({hasText:/^Host verification$/})});
  await expect(panel.getByText("Resume at Package and setup prerequisites")).toBeVisible();
  await expect(progress.getByRole("term")).toHaveText(["Host verification","Package and setup prerequisites","Host enrollment","Repository and pool linkage"]);
  await expect(progress.getByRole("definition")).toHaveText(["Verified.","Stopped for review.","Held; do not retry until resolved.","Not reported."]);
  await expect(panel.getByText("Never expose raw command output")).toHaveCount(0);
  await expect(panel.getByText(/Default profile root storage/)).toContainText("zfs");
  await expect(panel.getByText(/Default profile root storage/)).toContainText("Guarded ZFS scaling requires separate storage qualification");
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
  await expect(panel.getByRole("link",{name:/Continue to server discovery/})).toHaveCount(0);
  expect(calls).toEqual([{target_id:"testhost",action:"inspect"}]);
});

test("Add Server shows the exact scope and does not advance an unmatched daemon to enrollment",async({page})=>{
  const fp = "1".repeat(64);
  await page.route("**/admin/api/v1/incus-setup",async route=>{
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[{...target,bootstrap:{project:"runner-scope",listen:"10.40.0.7:8443",client_certificate_sha256:fp}}]}});
    return route.fulfill({json:{target_id:target.target_id,review_digest:"",connector_route:"unavailable_or_mismatch",report:{outcome:"observed",state:"configured",server_version:"6.0.4",placement_eligible:false}}});
  });
  const panel=await open(page);
  await expect(panel.getByText("runner-scope",{exact:true})).toBeVisible();
  await expect(panel.getByText("10.40.0.7:8443",{exact:true})).toBeVisible();
  await expect(panel.getByText(fp,{exact:true})).toBeVisible();
  await inspect(panel);
  await expect(panel.getByText(/could not verify/)).toBeVisible();
  await expect(panel.getByRole("link",{name:/Continue to server discovery/})).toHaveCount(0);
});

test("Add Server shows an existing installation hold without offering Apply after inspection",async({page})=>{
  const calls=[];
  await page.route("**/admin/api/v1/incus-setup",async route=>{
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[{
      ...target, unresolved_installation_hold:true, last_attempt:{status:"unknown"}
    }]}});
    const body=route.request().postDataJSON();calls.push(body);
    expect(body).toEqual({target_id:"testhost",action:"inspect"});
    return route.fulfill({json:{target_id:"testhost",review_digest:digest,
      report:{outcome:"observed",state:"missing",server_version:"6.0.4",placement_eligible:false}}});
  });
  const panel=await open(page);
  const hold=panel.getByText(/Installation on hold/);
  await expect(hold).toContainText("inspection does not clear the hold");
  await inspect(panel);
  await expect(panel.getByText(/Debian package candidate: 6\.0\.4/)).toBeVisible();
  await expect(hold).toBeVisible();
  await expect(panel.getByRole("checkbox")).toHaveCount(0);
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
  expect(calls).toHaveLength(1);
});

test("Add Server latches a coded Apply conflict only on the submitted target",async({page})=>{
  const other={...target,target_id:"other"};
  let listHold=false, applyCount=0;
  let started, finish;
  const entered=new Promise(resolve=>{started=resolve;});
  const allowResponse=new Promise(resolve=>{finish=resolve;});
  await page.route("**/admin/api/v1/incus-setup",async route=>{
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[
      {...target, unresolved_installation_hold:listHold}, other
    ]}});
    const body=route.request().postDataJSON();
    if(body.action==="apply"){
      applyCount++;
      expect(body.target_id).toBe("testhost");
      started();
      await allowResponse;
      return route.fulfill({status:409,json:{
        code:"unresolved_installation_hold",error:"An earlier installation outcome is unknown."
      }});
    }
    return route.fulfill({json:{target_id:body.target_id,review_digest:digest,
      report:{outcome:"observed",state:"missing",server_version:"6.0.4",placement_eligible:false}}});
  });
  const panel=await open(page);
  const hold=panel.getByText(/Installation on hold/);
  const select=panel.getByLabel("Incus setup target");
  const apply=panel.getByRole("button",{name:"Apply reviewed Incus setup"});
  await inspect(panel);
  await panel.getByRole("checkbox").check();
  await panel.getByLabel("Incus setup token").fill(token);
  await apply.click();
  await entered;
  try {
    await expect(select).toBeDisabled();
  } finally {
    finish();
  }
  await expect(hold).toBeVisible();
  await expect(panel.getByText(/Outcome unknown\. Reload target status/)).toHaveCount(0);
  await inspect(panel);
  await expect(panel.getByText(/Debian package candidate/)).toBeVisible();
  await expect(hold).toBeVisible();
  await expect(apply).toHaveCount(0);

  await select.selectOption("other");
  await expect(hold).toHaveCount(0);
  await inspect(panel);
  await expect(apply).toBeDisabled();
  await select.selectOption("testhost");
  await expect(hold).toBeVisible();

  // Only an explicit, authoritative refreshed status clears the local hold.
  listHold=undefined;
  await panel.getByLabel("Incus setup token").fill(token);
  await panel.getByRole("button",{name:"Load targets and installation status"}).click();
  await expect(panel.getByRole("status")).toContainText("Select a target");
  await expect(hold).toBeVisible();
  listHold=false;
  await panel.getByLabel("Incus setup token").fill(token);
  await panel.getByRole("button",{name:"Load targets and installation status"}).click();
  await expect(hold).toHaveCount(0);
  await expect(apply).toHaveCount(0);
  await inspect(panel);
  await expect(apply).toBeDisabled();
  expect(applyCount).toBe(1);
});

test("configured Incus handoff marks only a connector present in a fresh discovery list",async({page})=>{
  let profiles=["other","fixture-project"];
  let lists=0, discoveries=0, returnedProfile="fixture-project";
  await page.route("**/admin/api/v1/incus-setup",async route=>{
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[{...target,connector_profile:"fixture-project"}]}});
    expect(route.request().postDataJSON()).toEqual({target_id:"testhost",action:"inspect"});
    return route.fulfill({json:{target_id:"testhost",review_digest:"",connector_route:"authenticated_same_daemon",
      connector_profile:returnedProfile,report:{outcome:"observed",state:"configured",server_version:"7.0.2",root_storage_driver:"dir",placement_eligible:false}}});
  });
  await page.route("**/admin/api/v1/onboarding",async route=>{
    expect(route.request().method()).toBe("GET");
    lists++;
    return route.fulfill({json:{mode:"read-only-onboarding-preflight",probe_enabled:false,
      enrollment_supported:false,capacity_qualified:false,profiles:profiles.map(id=>({id}))}});
  });
  await page.route("**/admin/api/v1/onboarding/profiles/**",route=>{discoveries++;return route.abort();});
  const panel=await open(page);
  const discovery=page.locator("#server-discovery");
  const expectedRow=discovery.getByRole("listitem").filter({hasText:"fixture-project"});
  const otherRow=discovery.getByRole("listitem").filter({hasText:"other"});
  await discovery.getByRole("button",{name:"Load discovery profiles"}).click();
  await expect(expectedRow).toBeVisible();
  await inspect(panel);
  await expect(panel.getByText(/Default profile root storage/)).toContainText("dir");
  await expect(panel.getByText(/Default profile root storage/)).toContainText("Guarded dir placement is held");
  await expect(panel.getByText(/Default profile root storage/)).toContainText("dedicated private allocation and independent custody");
  const next=panel.getByRole("link",{name:/Continue to server discovery/});
  await next.press("Enter");
  await expect(page).toHaveURL(/#server-discovery$/);
  expect(lists).toBe(1);
  await expect(discovery.getByText(/Load current discovery profiles to check the connector/)).toBeVisible();
  await expect(expectedRow).not.toContainText("Suggested by Add Server");
  await expect(otherRow).not.toContainText("Suggested by Add Server");

  const refresh=discovery.getByRole("button",{name:"Refresh discovery profiles"});
  await refresh.click();
  await expect(expectedRow).toContainText("Suggested by Add Server");
  await expect(otherRow).not.toContainText("Suggested by Add Server");
  expect(discoveries).toBe(0);

  profiles=["other"];
  await refresh.click();
  await expect(discovery.getByText(/not in the current discovery list/)).toBeVisible();
  await expect(discovery).not.toContainText("fixture-project");
  await expect(otherRow).not.toContainText("Suggested by Add Server");
  expect(lists).toBe(3);
  expect(discoveries).toBe(0);

  returnedProfile="other";
  await inspect(panel);
  await expect(panel.getByText(/could not verify/)).toBeVisible();
  await expect(next).toHaveCount(0);
  await expect(discovery.getByText(/suggested by Add Server/i)).toHaveCount(0);
  expect(discoveries).toBe(0);
});

test("Add Server latches a hold from the exact inspected target without enabling connector handoff",async({page})=>{
  const other={...target,target_id:"other",connector_profile:"other-profile"};
  const selected={...target,connector_profile:"fixture-project",unresolved_installation_hold:false};
  let observations=0;
  await page.route("**/admin/api/v1/incus-setup",async route=>{
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[selected,other]}});
    const body=route.request().postDataJSON();
    expect(body).toEqual({target_id:"testhost",action:"inspect"});
    observations++;
    if(observations===1)return route.fulfill({json:{target_id:"other",review_digest:"",
      unresolved_installation_hold:true, connector_route:"not_checked",connector_profile:"other-profile",
      report:{outcome:"observed",state:"configured",server_version:"7.0.2",placement_eligible:false}}});
    return route.fulfill({json:{target_id:"testhost",review_digest:"",
      ...(observations===2?{unresolved_installation_hold:true}:{}),
      connector_route:observations===2?"not_checked":"authenticated_same_daemon",connector_profile:"fixture-project",
      report:{outcome:"observed",state:"configured",server_version:"7.0.2",placement_eligible:false}}});
  });
  const panel=await open(page);
  const select=panel.getByLabel("Incus setup target");
  const hold=panel.getByText(/Installation on hold/);
  const next=panel.getByRole("link",{name:/Continue to server discovery/});
  await inspect(panel);
  await expect(panel.getByRole("status")).toContainText("Unexpected target in response.");
  await expect(hold).toHaveCount(0);
  await select.selectOption("other");
  await expect(hold).toHaveCount(0);
  await select.selectOption("testhost");

  await inspect(panel);
  await expect(panel.getByText(/Preserve this installation/)).toBeVisible();
  await expect(hold).toBeVisible();
  await expect(panel.getByText(/Connector handoff is unavailable/)).toBeVisible();
  await expect(next).toHaveCount(0);
  await inspect(panel);
  await expect(panel.getByText(/Preserve this installation/)).toBeVisible();
  await expect(hold).toBeVisible();
  await expect(next).toHaveCount(0);
  await select.selectOption("other");
  await expect(hold).toHaveCount(0);
  expect(observations).toBe(3);
});

test("a reviewed bridge package is read-only, expires and never trusts the APT hint",async({page})=>{
  let mode="exact";
  await page.route("**/admin/api/v1/incus-setup",async route=>{
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[target]}});
    expect(route.request().postDataJSON()).toEqual({target_id:"testhost",action:"inspect"});
    return route.fulfill({json:{target_id:"testhost",review_digest:"",
      report:{outcome:"observed",state:"pristine_missing_dnsmasq",placement_eligible:false,
        bridge_apt_hint:{status:"unverified_local_candidate",version:"9.9",architecture:"amd64"}},
      bridge_dependency_preview:{status:"verified_candidate_pending_package_state",package:"dnsmasq-base",
        version:"2.91-1+deb13u2",architecture:"amd64",archive_verified:true,remaining_ms:mode==="exact"?2000:"2000"}}});
  });
  const panel=await open(page);
  await inspect(panel);
  const reviewed=panel.getByText(/Reviewed Debian candidate:/);
  await expect(reviewed).toContainText("dnsmasq-base 2.91-1+deb13u2 (amd64)");
  await expect(reviewed).toContainText("The local archive matched the reviewed checksum");
  await expect(reviewed).toContainText("Nothing was installed or approved");
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
  await expect(reviewed).toHaveCount(0,{timeout:4500});
  await expect(panel.getByText(/unverified local APT candidate/)).toContainText("9.9");
  mode="invalid";
  await inspect(panel);
  await expect(panel.getByText(/No current reviewed Debian candidate/)).toBeVisible();
  await expect(reviewed).toHaveCount(0);
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
});

test("the reviewed bridge candidate fails closed on sleep, rollback and BFCache restore",async({page})=>{
  let inspections=0;
  await page.route("**/admin/api/v1/incus-setup",async route=>{
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[target]}});
    expect(route.request().postDataJSON()).toEqual({target_id:"testhost",action:"inspect"});
    inspections++;
    return route.fulfill({json:{target_id:"testhost",review_digest:"",
      report:{outcome:"observed",state:"pristine_missing_dnsmasq",placement_eligible:false},
      bridge_dependency_preview:{status:"verified_candidate_pending_package_state",package:"dnsmasq-base",
        version:"2.91-1+deb13u2",architecture:"amd64",remaining_ms:120000}}});
  });
  const panel=await open(page);
  await page.evaluate(()=>{
    const start=Date.now(), frozen=performance.now();
    let wall=start;
    Object.defineProperty(performance,"now",{value:()=>frozen,configurable:true});
    Object.defineProperty(Date,"now",{value:()=>wall,configurable:true});
    window.setBridgeFixtureWall=(offset,eventName="focus")=>{
      wall=start+offset;
      if(eventName==="pageshow")window.dispatchEvent(new PageTransitionEvent("pageshow",{persisted:true}));
      else window.dispatchEvent(new Event(eventName));
    };
  });
  const reviewed=panel.getByText(/Reviewed Debian candidate:/);
  await inspect(panel);
  await expect(reviewed).toBeVisible();
  await page.evaluate(()=>window.setBridgeFixtureWall(121000));
  await expect(reviewed).toHaveCount(0);

  await page.evaluate(()=>window.setBridgeFixtureWall(0));
  await inspect(panel);
  await expect(reviewed).toBeVisible();
  await page.evaluate(()=>window.setBridgeFixtureWall(30000));
  await expect(reviewed).toBeVisible();
  // This rollback is still after request start, but before a seen wall value.
  await page.evaluate(()=>window.setBridgeFixtureWall(1000));
  await expect(reviewed).toHaveCount(0);

  await inspect(panel);
  await expect(reviewed).toBeVisible();
  await page.evaluate(()=>window.setBridgeFixtureWall(1000,"pageshow"));
  await expect(reviewed).toHaveCount(0);

  await inspect(panel);
  await expect(reviewed).toBeVisible();
  await page.evaluate(()=>window.setBridgeFixtureWall(NaN));
  await expect(reviewed).toHaveCount(0);
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
  expect(inspections).toBe(4);
});

const linkCredential = "c".repeat(64);
const linkReviewToken = "e".repeat(64);
const linkScope = {
  repository:"11111111-1111-4111-8111-111111111111",
  pool:"22222222-2222-4222-8222-222222222222",
  group:"33333333-3333-4333-8333-333333333333",
};
const linkGroupRevision = 19;
const enrolledHost = {host_id:"enrolled-stock-host",endpoint:"https://192.0.2.45:8443"};
const reviewedLink = (extra={}) => ({
  target:"testhost",status:"reviewed_dormant_only",review_token:linkReviewToken,
  expires_at:new Date(Date.now()+60000).toISOString(),...linkScope,...enrolledHost,group_policy_revision:linkGroupRevision,...extra,
});
async function useLinkManagement(panel, action) {
  await panel.getByLabel("Link management token",{exact:true}).fill(linkCredential);
  await panel.getByRole("button",{name:action,exact:true}).click();
}

for (const needsPolicyReview of [true,false]) {
  test("Add Server records only the reviewed dormant link, policy review "+needsPolicyReview,async({page})=>{
    let advertised="other";
    const requests=[];
    await page.route("**/admin/api/v1/incus-setup",route=>{
      expect(route.request().method()).toBe("GET");
      expect(route.request().headers().authorization).toBe("Bearer "+token);
      return route.fulfill({json:{targets:[{...target,dormant_linkage_target:advertised}]}});
    });
    await page.route("**/admin/api/v1/incus-setup/link/*",route=>{
      const request=route.request();
      expect(request.method()).toBe("POST");
      expect(request.headers().authorization).toBe("Bearer "+linkCredential);
      requests.push(request.postDataJSON());
      if (request.url().endsWith("/review"))return route.fulfill({json:reviewedLink({actor:"never-show-this-actor"})});
      return route.fulfill({json:{target:"testhost",...linkScope,...enrolledHost,group_policy_revision:linkGroupRevision,status:"historical_dormant_link",
        recorded_at:new Date().toISOString(),needs_policy_review:needsPolicyReview,
        binding:"never-show-this-binding"}});
    });
    const setup=await open(page);
    const link=setup.getByRole("region",{name:"Dormant repository and pool linkage"});
    await expect(link).toHaveCount(0);
    advertised="testhost";
    await setup.getByLabel("Incus setup token").fill(token);
    await setup.getByRole("button",{name:"Load targets and installation status"}).click();
    await expect(link).toBeVisible();
    await expect(link.getByLabel("Link management token")).toHaveValue("");
    await useLinkManagement(link,"Review dormant link");
    await expect(link.getByLabel("Link management token")).toHaveValue("");
    for (const id of Object.values(linkScope)) await expect(link.getByText(id,{exact:true})).toBeVisible();
    for (const identity of Object.values(enrolledHost)) await expect(link.getByText(identity,{exact:true})).toBeVisible();
    await expect(link).not.toContainText(linkReviewToken);
    await expect(link).not.toContainText("never-show-this-actor");
    const confirm=link.getByRole("button",{name:"Record reviewed dormant link",exact:true});
    await expect(confirm).toBeDisabled();
    await link.getByRole("checkbox",{name:"I confirm this exact dormant link only."}).check();
    await confirm.click();
    await expect(link.getByRole("status")).toContainText("Enter the separate management token");
    expect(requests).toEqual([{target:"testhost"}]);
    await useLinkManagement(link,"Record reviewed dormant link");
    await expect(link.getByRole("status")).toContainText("This did not enable placement.");
    await expect(link.getByRole("status")).toContainText(needsPolicyReview
      ? "A separate group policy review is still required."
      : "The association was already in the reviewed group policy.");
    await expect(link).not.toContainText("never-show-this-binding");
    expect(requests).toEqual([{target:"testhost"},{target:"testhost",review_token:linkReviewToken,confirm:true}]);
  });
}

test("Add Server discards foreign or expired link reviews and does not repeat an uncertain confirmation",async({page})=>{
  let reviews=0, confirmations=0, history=0;
  await page.route("**/admin/api/v1/incus-setup",route=>route.fulfill({json:{targets:[
    {...target,dormant_linkage_target:"testhost"},{...target,target_id:"other"}]}}));
  await page.route("**/admin/api/v1/incus-setup/link/*",route=>{
    const request=route.request();
    expect(request.headers().authorization).toBe("Bearer "+linkCredential);
    if (request.url().endsWith("/confirm")) {
      confirmations++;
      expect(request.postDataJSON()).toEqual({target:"testhost",review_token:linkReviewToken,confirm:true});
      return route.abort();
    }
    expect(request.postDataJSON()).toEqual({target:"testhost"});
    if (request.url().endsWith("/status")) {
      if (++history===1) return route.fulfill({status:409,json:{status:"no_verified_link_receipt_hold"}});
      return route.fulfill({json:{target:"testhost",...linkScope,...enrolledHost,
        status:"historical_dormant_link",recorded_at:new Date().toISOString(),needs_policy_review:false,
        group_policy_revision:history===2?linkGroupRevision+1:linkGroupRevision}});
    }
    reviews++;
    return route.fulfill({json:reviews===1?reviewedLink({target:"other"}):
      reviews===2?reviewedLink({expires_at:new Date(Date.now()-1000).toISOString()}):reviewedLink()});
  });
  const setup=await open(page);
  const link=setup.getByRole("region",{name:"Dormant repository and pool linkage"});
  const confirm=link.getByRole("button",{name:"Record reviewed dormant link",exact:true});
  for (let i=0;i<2;i++) {
    await useLinkManagement(link,"Review dormant link");
    await expect(link.getByRole("status")).toContainText("No current dormant link review was verified.");
    await expect(confirm).toHaveCount(0);
  }
  await useLinkManagement(link,"Review dormant link");
  await expect(confirm).toBeDisabled();
  // An otherwise valid review cannot be carried to a different selection
  // or reused when that previous target is selected again.
  await setup.getByLabel("Incus setup target").selectOption("other");
  await expect(link).toHaveCount(0);
  await setup.getByLabel("Incus setup target").selectOption("testhost");
  await expect(confirm).toHaveCount(0);
  await useLinkManagement(link,"Review dormant link");
  await link.getByRole("checkbox",{name:"I confirm this exact dormant link only."}).check();
  await useLinkManagement(link,"Record reviewed dormant link");
  await expect(link.getByRole("status")).toContainText("The confirmation outcome is unknown.");
  await expect(link.getByRole("button",{name:"Review dormant link",exact:true})).toHaveCount(0);
  await setup.getByLabel("Incus setup target").selectOption("other");
  await expect(link).toHaveCount(0);
  await setup.getByLabel("Incus setup target").selectOption("testhost");
  await expect(link.getByRole("status")).toContainText("No retry was sent.");
  for(let i=0;i<2;i++){
    await useLinkManagement(link,"Check historical dormant link without recording");
    await expect(link.getByText(/No matching historical dormant link receipt/)).toBeVisible();
    await expect(confirm).toHaveCount(0);
  }
  await useLinkManagement(link,"Check historical dormant link without recording");
  await expect(link.getByText(/Historical dormant link recorded. This is not current membership or a confirmation retry/)).toBeVisible();
  await expect(confirm).toHaveCount(0);
  expect([reviews,confirmations,history]).toEqual([4,1,3]);
});

const bridgeDigest="e".repeat(64);
const bridgePlan = extra=>({target_id:target.target_id,package:"dnsmasq-base",version:"2.91-1+deb13u2",architecture:"amd64",
  digest:bridgeDigest,expires_at:new Date(Date.now()+60_000).toISOString(),...extra});
async function sendBridge(panel, action) {
  await panel.getByLabel("Incus setup token",{exact:true}).fill(token);
  await panel.getByRole("button",{name:action,exact:true}).click();
  await expect(panel.getByLabel("Incus setup token",{exact:true})).toHaveValue("");
}

test("Add Server separates reviewed bridge package install from Incus setup and receipt",async({page})=>{
  const calls=[];
  let advertised="true", receipts=0, legacyHold=false;
  await page.route("**/admin/api/v1/incus-setup",route=>{
    const request=route.request();
    expect(request.headers().authorization).toBe("Bearer "+token);
    if(request.method()==="GET")return route.fulfill({json:{targets:[{...target,bridge_apply_configured:advertised,unresolved_installation_hold:legacyHold}]}});
    const body=request.postDataJSON();calls.push(body);
    const target_id=target.target_id;
    switch(body.action) {
      case "inspect":return route.fulfill({json:{target_id,review_digest:digest,unresolved_installation_hold:legacyHold,
        report:{outcome:"observed",state:"pristine",placement_eligible:false}}});
      case "bridge_review":return route.fulfill({json:{target_id,bridge_plan:bridgePlan()}});
      case "bridge_apply":return route.fulfill({status:202,json:{target_id,bridge_result:{status:"pending"}}});
      case "bridge_receipt":return ++receipts===1
        ? route.fulfill({status:409,json:{target_id,bridge_result:{status:"pending"}}})
        : route.fulfill({json:{target_id,bridge_result:{status:"verified_finite_closure",after_status:"c".repeat(64)}}});
      default: throw Error("Unexpected action");
    }
  });
  const setup=await open(page);
  const bridge=setup.getByRole("region",{name:"Bridge package prerequisite"});
  await expect(bridge).toHaveCount(0);
  advertised=true;
  await sendBridge(setup,"Load targets and installation status");
  await expect(bridge).toBeVisible();
  await sendBridge(setup,"Review bridge package");
  await expect(bridge.getByText("dnsmasq-base 2.91-1+deb13u2 (amd64)",{exact:true})).toBeVisible();
  const apply=bridge.getByRole("button",{name:"Install reviewed bridge package"});
  await expect(apply).toBeDisabled();
  await bridge.getByRole("checkbox").check();
  await sendBridge(setup,"Install reviewed bridge package");
  await expect(bridge.getByRole("status")).toContainText("may be pending");
  await expect(apply).toHaveCount(0);
  await expect(bridge.getByRole("button",{name:"Review bridge package"})).toBeDisabled();
  await sendBridge(setup,"Check bridge package receipt without installing");
  await expect(bridge.getByRole("status")).toContainText("may be pending");
  await sendBridge(setup,"Check bridge package receipt without installing");
  await expect(bridge.getByRole("status")).toContainText("Reload target status, then inspect the host");
  await expect(bridge).not.toContainText("c".repeat(64));
  legacyHold=true;
  await sendBridge(setup,"Load targets and installation status");
  await expect(setup.getByText(/Last installation: Held/)).toBeVisible();
  await inspect(setup);
  await expect(setup.getByRole("heading",{name:"Read-only host observation"})).toBeVisible();
  await expect(setup.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
  expect(calls).toEqual([
    {target_id:target.target_id,action:"bridge_review"},
    {target_id:target.target_id,action:"bridge_apply",review_digest:bridgeDigest,confirm_install:true},
    ...Array.from({length:2},()=>({target_id:target.target_id,action:"bridge_receipt"})),
    {target_id:target.target_id,action:"inspect"},
  ]);
});

test("Add Server refuses stale, foreign or incompatible package reviews and never retries an ambiguous package install",async({page})=>{
  let reviews=0, writes=0;
  await page.route("**/admin/api/v1/incus-setup",route=>{
    const request=route.request();expect(request.headers().authorization).toBe("Bearer "+token);
    if(request.method()==="GET")return route.fulfill({json:{targets:[{...target,bridge_apply_configured:true}]}});
    const body=request.postDataJSON(), target_id=target.target_id;
    switch(body.action) {
      case "bridge_review":return route.fulfill({json:{target_id,bridge_plan:bridgePlan(++reviews===1
        ? {target_id:"foreign"} : reviews===2 ? {expires_at:new Date(Date.now()-1_000).toISOString()} : reviews===3 ? {architecture:"arm64"} : {})}});
      case "bridge_apply":writes++;return route.abort();
      case "bridge_receipt":return route.fulfill({status:404,json:{}});
      default: throw Error("Unexpected action");
    }
  });
  const setup=await open(page);
  const bridge=setup.getByRole("region",{name:"Bridge package prerequisite"});
  const apply=bridge.getByRole("button",{name:"Install reviewed bridge package"});
  for (let i=0;i<3;i++){
    await sendBridge(setup,"Review bridge package");
    await expect(setup.getByRole("status")).toContainText("No verified bridge package information");
    await expect(apply).toHaveCount(0);
  }
  await sendBridge(setup,"Review bridge package");
  await bridge.getByRole("checkbox").check();
  await sendBridge(setup,"Install reviewed bridge package");
  await expect(bridge.getByRole("status")).toContainText("may be pending");
  await sendBridge(setup,"Check bridge package receipt without installing");
  await expect(setup.getByText(/No durable package receipt was found/)).toBeVisible();
  await expect(bridge.getByRole("button",{name:"Review bridge package"})).toBeDisabled();
  await expect(apply).toHaveCount(0);
  expect(writes).toBe(1);
});

for (const outcome of ["confirmed","unconfirmed"]) test("Add Server stages only reviewed disabled Stock pool and recovers without confirming again ("+outcome+")",async({page})=>{
  const exact={repository:"11111111-1111-4111-8111-111111111111",provider:"stock-incus",stage_id:"22222222-2222-4222-8222-222222222222"};
  const pool="33333333-3333-4333-8333-333333333333";
  const stageToken="e".repeat(64), management="c".repeat(64), spec="f".repeat(64), calls=[];
  let advertised="other", statusChecks=0;
  await page.route("**/admin/api/v1/incus-setup",route=>{
    expect(route.request().method()).toBe("GET");
    expect(route.request().headers().authorization).toBe("Bearer "+token);
    return route.fulfill({json:{targets:[{...target,stock_stage_target:advertised}]}});
  });
  await page.route("**/admin/api/v1/incus-setup/stock-stage/*",route=>{
    const req=route.request(), action=new URL(req.url()).pathname.split("/").at(-1), body=req.postDataJSON();
    expect(req.method()).toBe("POST");
    expect(req.headers().authorization).toBe("Bearer "+management);
    calls.push([action,body]);
    if(action==="review")return route.fulfill({json:{target:"testhost",status:"reviewed_disabled_only",
      ...exact,forge:"GitHub",review_token:stageToken,repository_fingerprint:"a".repeat(64),
      spec_fingerprint:spec,expires_at:new Date(Date.now()+60_000).toISOString()}});
    if(action==="confirm")return route.abort();
    if(++statusChecks===1)return route.fulfill({status:409,json:{status:"no_verified_receipt_hold"}});
    if(statusChecks===2)return route.fulfill({json:{target:"testhost",status:"historical_disabled_stage",...exact,provider:"foreign",pool}});
    if(outcome==="unconfirmed")return route.fulfill({status:409,json:{target:"testhost",status:"unconfirmed_disabled_pool_observed",...exact,pool,observed_at:new Date().toISOString()}});
    return route.fulfill({json:{target:"testhost",status:"historical_disabled_stage",...exact,pool}});
  });
  const panel=await open(page);
  const stage=panel.getByRole("region",{name:"Stage a disabled Stock pool"});
  await expect(stage).toHaveCount(0);
  advertised="testhost";
  await panel.getByLabel("Incus setup token",{exact:true}).fill(token);
  await panel.getByRole("button",{name:"Load targets and installation status",exact:true}).click();
  await expect(stage).toBeVisible();
  await expect(stage.getByText("Guided staging requires an original repository receipt already verified in the controller’s journal. A repository created manually in Stock GARM cannot use this step, even with its returned UUID. Manage it separately in Stock GARM.",{exact:true})).toBeVisible();
  const secret=stage.getByLabel("Stock pool management token");
  const use=async name=>{await secret.fill(management);await stage.getByRole("button",{name,exact:true}).click();await expect(secret).toHaveValue("");};
  await use("Review disabled Stock pool");
  await expect(stage.getByText(spec,{exact:true})).toBeVisible();
  await expect(stage.getByText(exact.provider,{exact:true})).toBeVisible();
  await expect(stage.getByText(exact.repository,{exact:true})).toBeVisible();
  await expect(stage).not.toContainText(stageToken);
  const create=stage.getByRole("button",{name:"Create reviewed disabled Stock pool"});
  await expect(create).toBeDisabled();
  await stage.getByRole("checkbox").check();
  await use("Create reviewed disabled Stock pool");
  await expect(stage.getByText("Stock stage held for read-only recovery. No retry was sent.")).toBeVisible();
  await expect(create).toHaveCount(0);
  for(let i=0;i<2;i++){
    await use("Check historical Stock pool stage without creating");
    await expect(stage.getByText(/No matching historical disabled-stage receipt was verified/)).toBeVisible();
    await expect(create).toHaveCount(0);
  }
  await use("Check historical Stock pool stage without creating");
  if(outcome==="unconfirmed") {
    await expect(stage.getByText(/Native GARM reported disabled pool/)).toContainText(pool);
    await expect(stage.getByText(/remains unconfirmed/)).toContainText(exact.stage_id);
    await expect(stage.getByText(/Historical disabled Stock pool stage recorded/)).toHaveCount(0);
  } else {
    await expect(stage.getByText(pool,{exact:true})).toBeVisible();
    await expect(stage.getByText(/This is not current qualification, activation or group membership/)).toBeVisible();
  }
  await expect(create).toHaveCount(0);
  expect(calls).toEqual([["review",{target:"testhost"}],
    ["confirm",{target:"testhost",review_token:stageToken,confirm:true}],
    ...Array.from({length:3},()=>["status",{target:"testhost"}])]);
});

test("Add Server confirms only exact inactive group intent and recovers via historical read",async({page})=>{
  const exact={target:"testhost",host_id:"enrolled-stock",repository:"11111111-1111-4111-8111-111111111111",
    provider:"stock-incus",pool:"22222222-2222-4222-8222-222222222222",group:"33333333-3333-4333-8333-333333333333",
    group_policy_revision:37,activation_allowed:false};
  const reviewToken="e".repeat(64), management="c".repeat(64), calls=[];
  let advertised="other", reviews=0, checks=0;
  await page.route("**/admin/api/v1/incus-setup",route=>{
    expect(route.request().headers().authorization).toBe("Bearer "+token);
    expect(route.request().method()).toBe("GET");
    return route.fulfill({json:{targets:[{...target,group_stage_target:advertised}]}});
  });
  await page.route("**/admin/api/v1/incus-setup/group-stage/*",route=>{
    const request=route.request(), action=new URL(request.url()).pathname.split("/").at(-1);
    expect(request.method()).toBe("POST");
    expect(request.headers().authorization).toBe("Bearer "+management);
    calls.push([action,request.postDataJSON()]);
    if(action==="review")return route.fulfill({json:{...exact,
      activation_allowed:++reviews===1,status:"reviewed_inactive_group_only",
      review_token:reviewToken,expires_at:new Date(Date.now()+60_000).toISOString()}});
    if(action==="confirm")return route.abort();
    return route.fulfill({json:{...exact,group_policy_revision:++checks===1?38:37,status:"historical_inactive_group_stage"}});
  });
  const setup=await open(page), panel=setup.getByRole("region",{name:"Inactive group intent"});
  await expect(panel).toHaveCount(0);
  advertised="testhost";
  await setup.getByLabel("Incus setup token").fill(token);
  await setup.getByRole("button",{name:"Load targets and installation status"}).click();
  await expect(panel).toBeVisible();
  const secret=panel.getByLabel("Group intent management token");
  await expect(secret).toHaveValue("");
  const use=async name=>{await secret.fill(management);await panel.getByRole("button",{name,exact:true}).click();await expect(secret).toHaveValue("");};
  const record=panel.getByRole("button",{name:"Record reviewed inactive group intent"});
  await use("Review inactive group intent");
  await expect(panel.getByText(/No exact inactive group intent review/)).toBeVisible();
  await expect(record).toHaveCount(0);
  await use("Review inactive group intent");
  for(const value of [exact.repository,exact.pool,exact.provider,exact.group,exact.host_id,"37"])
    await expect(panel.getByText(value,{exact:true})).toBeVisible();
  await expect(panel).not.toContainText(reviewToken);
  await expect(record).toBeDisabled();
  await panel.getByRole("checkbox").check();
  await use("Record reviewed inactive group intent");
  await expect(panel.getByText(/Group intent held for read-only recovery/)).toBeVisible();
  await expect(record).toHaveCount(0);
  await use("Check historical group intent without recording");
  await expect(panel.getByText(/No matching historical group intent/)).toBeVisible();
  await expect(record).toHaveCount(0);
  await use("Check historical group intent without recording");
  await expect(panel.getByText(/Historical inactive group intent recorded. This is not active membership/)).toBeVisible();
  expect(calls).toEqual([["review",{target:"testhost"}],["review",{target:"testhost"}],
    ["confirm",{target:"testhost",review_token:reviewToken,confirm:true}],
    ["status",{target:"testhost"}],["status",{target:"testhost"}]]);
});

test("Add Server preflight distinguishes clean, preserved, and partial hosts without dispatching changes",async({page})=>{
  const fixture=[
    {incus:"missing",reason:"clean_candidate",zfs:"stock_dir_separate_lane",monitor:"not_requested",last:null},
    {incus:"configured",reason:"configured_preserve",zfs:"stock_dir_existing",monitor:"ready",last:"verified"},
    {incus:"manual_review",reason:"daemon_inactive",zfs:"uncertain_topology",monitor:"installed_not_enrolled",last:"unknown"},
  ];
  let selected=0;
  const calls=[];
  await page.route("**/admin/api/v1/incus-setup",route=>{
    const request=route.request();
    expect(request.headers().authorization).toBe("Bearer "+token);
    const row=fixture[selected];
    if(request.method()==="GET")return route.fulfill({json:{targets:[{
      ...target,...(row.last?{last_attempt:{status:row.last}}:{}),
      unresolved_installation_hold:row.last==="unknown"
    }]}});
    calls.push(request.postDataJSON());
    const status=(state,reason_code)=>({state,reason_code,next_action:"never-display-untrusted-action"});
    return route.fulfill({json:{target_id:"testhost",report:{state:row.incus,outcome:"observed",placement_eligible:false},
      host_preflight:{incus:status(row.incus,row.reason),zfs:status(row.zfs),monitor:status(row.monitor)}}});
  });
  const panel=await open(page);
  const preflight=panel.getByRole("region",{name:"Host preflight"});
  const row=name=>preflight.getByRole("group",{name,exact:true});
  async function listAgain(){
    await panel.getByLabel("Incus setup token").fill(token);
    await panel.getByRole("button",{name:"Load targets and installation status"}).click();
    await expect(preflight).toHaveCount(0);
  }
  await expect(preflight).toHaveCount(0);
  await inspect(panel);
  await expect(row("Incus")).toContainText("Absent");
  await expect(panel.getByText(/Keep the host as it is and review the Incus and connector evidence/)).toBeVisible();
  await expect(row("ZFS")).toContainText("does not verify ZFS");
  await expect(row("Host monitor")).toContainText("Not requested");
  await expect(preflight).not.toContainText("never-display-untrusted-action");
  selected=1;
  await listAgain();
  await inspect(panel);
  await expect(row("Incus")).toContainText("Preserve it");
  await expect(row("ZFS")).toContainText("Existing stock dir storage");
  await expect(row("Host monitor")).toContainText("Ready for review");
  await expect(panel.getByText(/Last installation: Verified/)).toBeVisible();
  await expect(preflight).toContainText("does not enable placement");
  selected=2;
  await listAgain();
  await inspect(panel);
  await expect(row("Incus")).toContainText("local daemon is inactive");
  await expect(row("ZFS")).toContainText("Partial");
  await expect(row("Host monitor")).toContainText("enrollment is not verified");
  await expect(panel.getByText(/Last installation: Held/)).toBeVisible();
  await expect(panel.getByText(/Ask the host operator to reconcile the original setup attempt/)).toBeVisible();
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
  expect(calls).toEqual(Array.from({length:3},()=>({target_id:"testhost",action:"inspect"})));
});

test("Add Server preflight shows independent existing-host monitor adoption and withheld states without modifying the host",async({page})=>{
  let monitor={
    state:"ready",category:"configured",reason_code:"ready",next_action:"preserve",
    activation:"fixed_ssh_command",adopted:true,lineage:"existing_host",
  };
  const calls=[];
  await page.route("**/admin/api/v1/incus-setup",route=>{
    const request=route.request();
    expect(request.headers().authorization).toBe("Bearer "+token);
    if(request.method()==="GET")return route.fulfill({json:{targets:[target]}});
    calls.push(request.postDataJSON());
    return route.fulfill({json:{target_id:"testhost",
      report:{state:"configured",outcome:"observed",placement_eligible:false},
      host_preflight:{
        incus:{state:"configured",category:"configured",reason_code:"configured_root",next_action:"preserve"},
        zfs:{state:"stock_dir_existing",category:"configured",reason_code:"stock_dir_existing",next_action:"preserve"},
        monitor,
      }}});
  });
  const panel=await open(page);
  const monitorRow=panel.getByRole("region",{name:"Host preflight"}).getByRole("group",{name:"Host monitor",exact:true});
  await inspect(panel);
  await expect(monitorRow).toContainText("Adopted (existing host)");
  await expect(monitorRow).toContainText("Independently commissioned existing-host monitor adopted and bound to this exact machine, boot, Incus daemon, and disabled enrollment without prepared-image lineage");
  await expect(monitorRow).toContainText("Existing configuration, active jobs and services are preserved");
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);

  monitor={state:"observation_unavailable",category:"unknown",reason_code:"monitor_observation_unavailable",next_action:"verify_evidence",lineage:"existing_host"};
  await inspect(panel);
  await expect(monitorRow).toContainText("Existing-host monitor adoption is withheld: verify the independently signed existing-host commissioning receipt");
  await expect(monitorRow).toContainText("Existing host configuration and services remain untouched");

  monitor={state:"ownership_mismatch",category:"foreign_conflicting",reason_code:"ownership_mismatch",next_action:"review_ownership",activation:"fixed_ssh_command",lineage:"existing_host"};
  await inspect(panel);
  await expect(monitorRow).toContainText("Identity mismatch");
  await expect(monitorRow).toContainText("adoption was not recorded and the existing monitor was left unchanged");
  expect(calls).toEqual(Array.from({length:3},()=>({target_id:"testhost",action:"inspect"})));
});

test("Add Server preflight stays honest for legacy and malformed inspect responses",async({page})=>{
  let legacy=true;
  await page.route("**/admin/api/v1/incus-setup",route=>{
    const request=route.request();
    expect(request.headers().authorization).toBe("Bearer "+token);
    if(request.method()==="GET")return route.fulfill({json:{targets:[target]}});
    expect(request.postDataJSON()).toEqual({target_id:"testhost",action:"inspect"});
    return route.fulfill({json:{target_id:"testhost",report:{state:"configured",root_storage_driver:"zfs",
      outcome:"observed",placement_eligible:false},...(legacy?{}:{host_preflight:{
        incus:{state:"missing",reason_code:"contradiction"},
        zfs:{state:"observation_unavailable",reason_code:"private-diagnostic"},
        monitor:{state:"constructor",reason_code:"private-monitor-diagnostic"},
      }})}});
  });
  const panel=await open(page), preflight=panel.getByRole("region",{name:"Host preflight"});
  const row=name=>preflight.getByRole("group",{name,exact:true});
  await inspect(panel);
  await expect(row("Incus")).toContainText("Preserve it");
  await expect(row("ZFS")).toContainText("Not reported");
  await expect(row("Host monitor")).toContainText("Not reported");
  legacy=false;
  await inspect(panel);
  await expect(row("Incus")).toContainText("Unknown");
  await expect(row("ZFS")).toContainText("Unknown");
  await expect(row("Host monitor")).toContainText("Unknown");
  await expect(preflight).not.toContainText("private-");
  await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
});

test("Add Server does not offer Stock dir fallback on an explicit ZFS request",async({page})=>{
  const posts=[];
  let oldDigest=false;
  await page.route("**/admin/api/v1/incus-setup",route=>{
    const request=route.request();
    expect(request.headers().authorization).toBe("Bearer "+token);
    if(request.method()==="GET")return route.fulfill({json:{targets:[target]}});
    posts.push(request.postDataJSON());
    return route.fulfill({json:{target_id:"testhost",review_digest:oldDigest?digest:"",
      report:{state:"missing",server_version:"6.0.4+deb13u1",outcome:"observed",placement_eligible:false},
      host_preflight:{stock_dir_apply_withheld:true,
        incus:{state:"missing",reason_code:"clean_candidate"},
        zfs:{state:"observation_unavailable",reason_code:"zfs_inventory_unverified",next_action:"review_zfs_without_stock_dir",requested_driver:"zfs"},
        monitor:{state:"not_requested"}}}});
  });
  const panel=await open(page);
  const review=panel.getByRole("region",{name:"Host preflight"});
  for(const includeStaleDigest of [false,true]){
    oldDigest=includeStaleDigest;
    await inspect(panel);
    await expect(review.getByText(/Guided ZFS setup is not offered, and Stock dir will not be used as a fallback/)).toBeVisible();
    await expect(panel.getByRole("heading",{name:"Changes awaiting approval"})).toHaveCount(0);
    await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
  }
  expect(posts).toEqual(Array.from({length:2},()=>({target_id:"testhost",action:"inspect"})));
});

test("Add Server shows passive ZFS facts without qualifying topology or trusting conflicting evidence",async({page})=>{
  const calls=[];
  const valid={tools:"partial",module:"loaded",imported:"unavailable",importables:"not_observed",incus_reobserved:true};
  const cases=[{passive:valid},{passive:{...valid,imported:"verified"}},
    {passive:{...valid,incus_reobserved:false}},{passive:valid,driver:"dir"},{passive:undefined}];
  let index=0;
  await page.route("**/admin/api/v1/incus-setup",route=>{
    const request=route.request();
    expect(request.headers().authorization).toBe("Bearer "+token);
    if(request.method()==="GET")return route.fulfill({json:{targets:[target]}});
    calls.push(request.postDataJSON());
    const {passive,driver="zfs"}=cases[index++];
    return route.fulfill({json:{target_id:"testhost",review_digest:"",
      report:{outcome:"observed",state:"configured",placement_eligible:false,root_storage_driver:"zfs"},
      host_preflight:{incus:{state:"configured"},
        zfs:{state:"observation_unavailable",reason_code:"zfs_topology_not_observed",
          configured_driver:driver,requested_driver:"zfs",passive_storage:passive},
        monitor:{state:"not_requested"}}}});
  });
  const panel=await open(page), evidence=panel.getByRole("region",{name:"Passive ZFS evidence"});
  await expect(evidence).toHaveCount(0);
  await inspect(panel);
  await expect(evidence).toContainText("Only one of the local zfs and zpool tools was observed.");
  await expect(evidence).toContainText("Kernel module observed loaded.");
  await expect(evidence).toContainText("Existing Incus root was re-observed");
  await expect(evidence).toContainText("Imported pool topology is unverified.");
  await expect(evidence).toContainText("does not qualify ZFS for guarded scaling or authorize changes.");
  for(let attempt=0;attempt<3;attempt++){
    await inspect(panel);
    await expect.poll(()=>index).toBe(attempt+2);
    await expect(evidence).toContainText("Passive evidence could not be verified.");
    await expect(evidence).not.toContainText("Kernel module observed loaded.");
    await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
  }
  await inspect(panel);
  await expect.poll(()=>index).toBe(5);
  await expect(panel.getByRole("region",{name:"Host preflight"})).toBeVisible();
  await expect(evidence).toHaveCount(0);
  expect(calls).toEqual(Array.from({length:5},()=>({target_id:"testhost",action:"inspect"})));
});

test("Add Server treats a passive collector executable only as an unverified wiring hint",async({page})=>{
  const artifact={state:"present_unverified",collector:"capacity-host-inventory/garm-host-pressure-v1"};
  const hint={state:"observation_unavailable",reason_code:"monitor_artifact_present_unverified",artifact_hint:artifact};
  const monitors=[
    hint,
    {...hint,artifact_hint:{...artifact,collector:"foreign-collector-name"}},
    {state:"ready",artifact_hint:artifact},
    {state:"not_requested"},
  ];
  let inspections=0;
  await page.route("**/admin/api/v1/incus-setup",route=>{
    const request=route.request();
    expect(request.headers().authorization).toBe("Bearer "+token);
    if(request.method()==="GET")return route.fulfill({json:{targets:[target]}});
    expect(request.postDataJSON()).toEqual({target_id:"testhost",action:"inspect"});
    return route.fulfill({json:{target_id:"testhost",report:{outcome:"observed",state:"configured",placement_eligible:false,
      resource_monitor_hint:artifact},host_preflight:{incus:{state:"configured"},monitor:monitors[inspections++]}}});
  });
  const panel=await open(page);
  const monitor=panel.getByRole("region",{name:"Host preflight"}).getByRole("group",{name:"Host monitor",exact:true});
  await inspect(panel);
  await expect(monitor).toContainText("A collector executable was observed.");
  await expect(monitor).toContainText("Its identity, enrollment and health were not verified.");
  await expect(monitor).toContainText("Review its wiring separately.");
  await expect(monitor).not.toContainText("Ready");
  await expect(monitor.getByRole("button")).toHaveCount(0);
  await inspect(panel);
  await expect(monitor).toContainText("Unknown");
  await expect(monitor).not.toContainText("collector executable");
  await expect(monitor).not.toContainText("foreign-collector-name");
  await inspect(panel);
  await expect(monitor).toContainText("Ready for review");
  await expect(monitor).not.toContainText("collector executable");
  await inspect(panel);
  await expect(monitor).toContainText("Not requested");
  await expect(monitor).not.toContainText("collector executable");
  expect(inspections).toBe(4);
});

test("prepared clean baseline only initializes a freshly reviewed pristine target without package writes",async({page})=>{
  const snapshots=[
    {state:"missing",review_digest:digest,version:"6.0.4+deb13u1"},
    {state:"pristine_missing_dnsmasq",review_digest:digest,version:"6.0.4"},
    {state:"configured",review_digest:digest,version:"6.0.4"},
    {state:"manual_review",review_digest:digest},
    {state:"unknown",review_digest:digest},
    {state:"pristine",review_digest:""},
    {state:"pristine",review_digest:digest},
    {state:"pristine",review_digest:digest},
  ];
  const calls=[];
  let observations=0;
  await page.route("**/admin/api/v1/incus-setup",route=>{
    const request=route.request();
    expect(request.headers().authorization).toBe("Bearer "+token);
    if(request.method()==="GET")return route.fulfill({json:{targets:[{...target,clean_baseline_profile:true}]}});
    const body=request.postDataJSON();calls.push(body);
    if(body.action==="apply")return route.fulfill({status:202,json:{target_id:"testhost",status:"unknown",review_digest:digest}});
    const p=snapshots[observations++];
    return route.fulfill({json:{target_id:"testhost",review_digest:p.review_digest,
      report:{outcome:"observed",state:p.state,server_version:p.version,placement_eligible:false}}});
  });
  const panel=await open(page);
  const apply=panel.getByRole("button",{name:"Apply reviewed Incus setup",exact:true});
  await expect(panel.getByText(/Prepared clean-image target/)).toBeVisible();
  for(const message of [/Prepared Incus was not found/,/missing a bridge prerequisite/,/Preserve this installation/,
    /Existing, partial or uncertain Incus state/,/prepared host could not be verified/,/No current prepared initialization is offered/]){
    await inspect(panel);
    await expect(panel.getByText(message)).toBeVisible();
    await expect(apply).toHaveCount(0);
    await expect(panel.getByText(/apt-get install incus/)).toHaveCount(0);
  }
  await inspect(panel);
  await expect(apply).toBeDisabled();
  await expect(panel.getByText(/Review the pinned setup changes below/)).toBeVisible();
  await expect(panel.getByText(/Prepared initialization only:/)).toContainText("No APT commands or package changes");
  await panel.getByRole("checkbox",{name:"I approve only the reviewed prepared initialization on this pinned host."}).check();
  await expect(apply).toBeEnabled();
  await page.evaluate(()=>window.dispatchEvent(new PageTransitionEvent("pageshow",{persisted:true})));
  await expect(apply).toHaveCount(0);
  await expect(panel.getByText(/No current prepared initialization is offered/)).toBeVisible();
  await inspect(panel);
  await expect(apply).toBeDisabled();
  await panel.getByRole("checkbox",{name:"I approve only the reviewed prepared initialization on this pinned host."}).check();
  await panel.getByLabel("Incus setup token").fill(token);
  await apply.click();
  await expect(panel.getByText(/Installation request recorded; completion is not verified/)).toBeVisible();
  expect(calls).toEqual([
    ...Array.from({length:snapshots.length},()=>({target_id:"testhost",action:"inspect"})),
    {target_id:"testhost",action:"apply",review_digest:digest,confirm_install:true}
  ]);
});

test("Add Server shows only a complete logical ZFS reference from the matching passive check",async({page})=>{
  const pool="incus-zfs-"+ "p".repeat(42), source="tank/"+("dataset-"+ "s".repeat(50)+"/").repeat(3)+"root";
  const tuple={incus_root_pool:pool,configured_zfs_source:source};
  const cases=[
    {tuple}, {tuple:{incus_root_pool:pool}}, {tuple:{...tuple,configured_zfs_source:"tank/../other"}},
    {tuple:{...tuple,configured_zfs_source:"tank/root\n"}}, {tuple:{...tuple,guid:"123"}}, {tuple,driver:"dir"},
    {tuple,noPassive:true},
  ];
  let index=0;
  await page.route("**/admin/api/v1/incus-setup",route=>{
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[target]}});
    expect(route.request().postDataJSON()).toEqual({target_id:"testhost",action:"inspect"});
    const {tuple,driver="zfs",noPassive}=cases[index++];
    return route.fulfill({json:{target_id:"testhost",review_digest:"",
      report:{outcome:"observed",state:"configured",placement_eligible:false,root_storage_driver:"zfs"},
      host_preflight:{incus:{state:"configured"},
        zfs:{state:"observation_unavailable",reason_code:"zfs_topology_not_observed",requested_driver:"zfs",
          configured_driver:driver,configured_zfs:tuple,
          passive_storage:noPassive?undefined:{tools:"present",module:"loaded",imported:"unavailable",importables:"not_observed",incus_reobserved:true}},
        monitor:{state:"not_requested"}}}});
  });
  const panel=await open(page);
  await page.setViewportSize({width:390,height:844});
  await inspect(panel);
  const evidence=panel.getByRole("region",{name:"Passive ZFS evidence"});
  await expect(evidence.getByText(pool,{exact:true})).toBeVisible();
  const sourceText=evidence.getByText(source,{exact:true});
  await expect(sourceText).toBeVisible();
  await expect(sourceText).toHaveCSS("overflow-wrap","anywhere");
  await expect(evidence).toContainText("The physical ZFS pool and dataset were not verified.");
  for(let count=2;count<=cases.length;count++){
    await inspect(panel);
    await expect.poll(()=>index).toBe(count);
    await expect(panel.getByText("Configured Incus root pool",{exact:true})).toHaveCount(0);
    await expect(panel.getByText("Configured ZFS source",{exact:true})).toHaveCount(0);
    await expect(panel.getByRole("button",{name:"Apply reviewed Incus setup"})).toHaveCount(0);
  }
});

test("selecting a commissioned repository binds the handoff receipt to that registration",async({page})=>{
  const ids=["11111111-1111-4111-8111-111111111111","22222222-2222-4222-8222-222222222222"];
  await page.route("**/admin/api/v1/incus-setup",route=>route.fulfill({json:{targets:[{...target,repository_handoff_target:target.target_id,stock_stage_target:target.target_id,repository_handoff_ids:ids}]}}));
  const seen=[];
  await page.route("**/admin/api/v1/incus-setup/repository-handoff/status",route=>{
    const req=route.request(),body=req.postDataJSON();
    expect(req.headers().authorization).toBe("Bearer "+"c".repeat(64));
    expect(body.target).toBe(target.target_id);
    seen.push(body.repository_id);
    const returned=seen.length===2?ids[0]:body.repository_id;
    return route.fulfill({json:{target:target.target_id,repository_id:returned,owner:"team",name:returned===ids[0]?"alpha":"beta",
      link_id:"33333333-3333-4333-8333-333333333333",github_id:"111",github_owner_id:"2",credential_name:"native-app",credential_id:27,
      credential_updated_at:"2026-01-01T00:00:00Z",observed_at:new Date().toISOString(),forge_endpoint:"github",status:"linked_verified_native_registration"}});
  });
  const panel=await open(page),selector=panel.getByRole("combobox",{name:"Commissioned native repository"}),handoff=panel.getByRole("region",{name:"Stock GARM repository handoff"});
  await expect(handoff).toHaveCount(0);
  async function check(){
    await handoff.getByLabel("Repository handoff management token").fill("c".repeat(64));
    await handoff.getByRole("button",{name:"Check verified repository link"}).click();
  }
  await selector.selectOption(ids[0]);await check();
  await expect(handoff.getByText("team/alpha")).toBeVisible();
  await selector.selectOption(ids[1]);await expect(handoff.getByText("team/alpha")).toHaveCount(0);
  await check();await expect(handoff.getByText(/No link was verified/)).toBeVisible();
  await check();await expect(handoff.getByText("team/beta")).toBeVisible();
  expect(seen).toEqual([ids[0],ids[1],ids[1]]);
});

test("selected GitHub repositories reach a group draft only through matching native receipts", async ({page})=>{
  const ids = ["11111111-1111-4111-8111-111111111111","22222222-2222-4222-8222-222222222222"];
  const pools = ["33333333-3333-4333-8333-333333333333","44444444-4444-4444-8444-444444444444"];
  const rows = ["alpha","beta"].map((name,i)=>({owner:"team",name,id:String(111+i),owner_id:"2"}));
  const resources={cpu_millis:0, ram_mib:0, runners:0};
  await page.route("**/admin/api/v1/overview",route=>route.fulfill({json:{
    mode:"experimental-ledger",management_enabled:false,policy_revision:"f".repeat(64),
    experimental_provisioning_enabled:false,admission_ready:false,epoch:0,
    immutable_execution_plans:0,legacy_unplanned_reservations:0,legacy_source_preparations:0,
    observed_at:new Date().toISOString(),global:{budget:resources,allocated:resources},
    hosts:[],pools:[],states:{},events:[],repository_catalog_available:true
  }}));
  await page.route("**/admin/api/v1/github-repository-catalog**",route=>{
    const repo = rows.find(row=>route.request().url().endsWith("/"+row.id));
    return route.fulfill({json:{registration_available:false,...(repo ?
      {repository:repo,archived:false,disabled:false} : {repositories:rows})}});
  });
  await page.route("**/admin/api/v1/incus-setup",route=>route.fulfill({json:{targets:[{
    ...target,repository_handoff_target:target.target_id,repository_handoff_ids:ids
  }]}}));
  let wrongOwner = true;
  await page.route("**/admin/api/v1/incus-setup/repository-handoff/status",route=>{
    const id = route.request().postDataJSON().repository_id, row = rows[ids.indexOf(id)];
    return route.fulfill({json:{target:target.target_id,repository_id:id,owner:row.owner,name:row.name,
      link_id:"55555555-5555-4555-8555-555555555555",github_id:row.id,github_owner_id:wrongOwner?"3":row.owner_id,
      credential_name:"native-app",credential_id:27,credential_updated_at:"2026-01-01T00:00:00Z",
      observed_at:new Date().toISOString(),forge_endpoint:"github",status:"linked_verified_native_registration"}});
  });
  await page.route("**/admin/api/v1/broker-policy",route=>{
    expect(route.request().method()).toBe("GET");
    return route.fulfill({json:{policy:{revision:1,repositories:ids.map((id,i)=>({
      id,weight:1,max_runners:1,pools:[{id:pools[i],max_runners:1,warm_idle:0}]
    }))},advisory_only:true,writes_enabled:true,eligible_hosts:["host-a"],group_charges:{}}});
  });
  const panel=await open(page), catalog=page.locator("#github-repository-catalog"), policy=page.locator("#broker-policy");
  await catalog.getByText("Load repository catalog").click();
  for (const row of rows) {
    await catalog.getByLabel("Repository",{exact:true}).selectOption(row.id);
    await catalog.getByText("Review repository",{exact:true}).click();
    await catalog.getByText("Add to onboarding checklist").click();
  }
  await policy.getByText("Add server group").click();
  const assign = policy.getByText("Assign selected pools to this draft group");
  for (const id of [ids[0],...ids]) {
    await expect(assign).toHaveCount(0);
    await panel.getByLabel("Commissioned native repository").selectOption(id);
    await panel.getByLabel("Repository handoff management token").fill("c".repeat(64));
    await panel.getByText("Check verified repository link").click();
    if (wrongOwner) {
      await expect(panel.getByText(/No current checklist match/)).toBeVisible();
      await expect(catalog).not.toContainText(id);
      wrongOwner=false;
    } else await expect(catalog).toContainText(id);
  }
  await assign.click();
  for (const pool of pools) await expect(policy.getByLabel("Pool "+pool,{exact:true})).toBeChecked();
  await expect(policy.getByText("All selected pools are in this draft group.")).toBeVisible();
  await catalog.getByText("Remove alpha from checklist").click();
  await expect(policy.getByText(/Selection changed\./)).toBeVisible();
  await expect(policy.getByText("Save capacity policy",{exact:true})).toBeDisabled();
  for(const pool of pools) await expect(policy.getByLabel("Pool "+pool,{exact:true})).toBeChecked();
});

test("resume from journal, inspect the platform and distinguish connector from enrollment",async({page})=>{
  const attempt={target_id:target.target_id,review_digest:digest,status:"verified"};
  const connector_profile="fixture-project";
  const requests=[];
  await page.route("**/admin/api/v1/incus-setup",route=>{
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[{
      ...target,connector_profile,last_attempt:attempt,recent_attempts:[attempt]
    }]}});
    requests.push(route.request().postDataJSON());
    return route.fulfill({json:{target_id:target.target_id,connector_profile,connector_route:"authenticated_same_daemon",
      workflow:{verify:{state:"verified"},prerequisites:{state:"complete"},enrollment:{state:"verified"}},
      report:{outcome:"observed",state:"configured",incus_preflight_reason:"configured_preserve",server_version:"6.0.4",placement_eligible:false}}});
  });
  const panel=await open(page);
  await panel.getByText("Recent Incus installation attempts (1)").click();
  await expect(panel.getByText(digest,{exact:true})).toBeVisible();
  await inspect(panel);
  await expect(panel.getByText("Resume at Host enrollment")).toBeVisible();
  await expect(panel.getByText(/Connector check only/)).toBeVisible();
  await expect(panel.getByText(/Debian 13 and systemd checks passed/)).toBeVisible();
  await panel.getByRole("link",{name:/Inspect CPU/}).click();
  await expect(page.getByRole("button",{name:"Load approved SSH targets"})).toBeVisible();
  expect(requests).toEqual([{target_id:target.target_id,action:"inspect"}]);
});

test("stock setup loses approval on expiry and compares package versions on reinspection",async({page})=>{
  let observations=0;
  await page.route("**/admin/api/v1/incus-setup",route=>{
    if(route.request().method()==="GET")return route.fulfill({json:{targets:[target]}});
    expect(route.request().postDataJSON()).toEqual({target_id:target.target_id,action:"inspect"});
    return route.fulfill({json:{target_id:target.target_id,review_digest:digest,
      report:{outcome:"observed",state:"missing",server_version:"6.0."+ ++observations,placement_eligible:false}}});
  });
  const panel=await open(page);
  await inspect(panel);
  await panel.getByRole("checkbox").check();
  const apply=panel.getByRole("button",{name:"Apply reviewed Incus setup"});
  await expect(apply).toBeEnabled();
  await page.evaluate(()=>{
    const expired=Date.now()+301000;
    Date.now=()=>expired;
    window.dispatchEvent(new Event("focus"));
  });
  await expect(apply).toHaveCount(0);
  await expect(panel.getByText(/Setup review expired/)).toBeVisible();
  await inspect(panel);
  await expect(panel.getByText(/Changed since previous inspection · Version/)).toBeVisible();
  await expect(apply).toBeDisabled();
  expect(observations).toBe(2);
});

test("follow installation receipt accepts only the reviewed identity and never posts",async({page})=>{
  let reads=0;
  await page.route("**/admin/api/v1/incus-setup",async route=>{
    expect(route.request().method()).toBe("GET");
    reads++;
    const row={...target,running:reads===1,unresolved_installation_hold:reads===1,
      last_attempt:{target_id:target.target_id,review_digest:digest,status:reads===1?"unknown":"verified"}};
    if(reads===2)row.recipe_sha256="c".repeat(64);
    return route.fulfill({json:{targets:[row]}});
  });
  const panel=await open(page);
  for(const expected of ["Receipt follow stopped","Matching installation receipt verified"]){
    await panel.getByLabel("Incus setup token").fill(token);
    await panel.getByRole("button",{name:/Follow installation receipt/}).click();
    await expect(panel).toContainText(expected);
  }
  expect(reads).toBe(3);
});

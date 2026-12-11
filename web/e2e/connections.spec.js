import {expect} from '@playwright/test';import {test} from './fixtures.js';
test('guided connection review, cancellation, discovery and local revocation',async({page})=>{
 await page.goto('/');await page.getByLabel('Admin read token',{exact:true}).fill('a'.repeat(64));await page.getByRole('button',{name:'Connect read-only',exact:true}).click();await page.getByRole('link',{name:'Servers',exact:true}).click();
 const panel=page.locator('#connection-management');await panel.locator('summary').click();
 const token=panel.getByLabel('Connection management token',{exact:true});await token.fill('c'.repeat(64));await panel.getByRole('button',{name:'Reload connections',exact:true}).click();
 await panel.getByRole('button',{name:'Add connection draft',exact:true}).click();await panel.getByLabel('Connection profile ID',{exact:true}).fill('dynamic-ui');
 await token.fill('c'.repeat(64));await panel.getByRole('button',{name:'Save connection draft',exact:true}).click();await expect(panel.getByRole('button',{name:'Review key for dynamic-ui',exact:true})).toBeVisible();
 await panel.getByRole('button',{name:'Review key for dynamic-ui',exact:true}).click();await expect(panel.getByRole('button',{name:'Approve reviewed connection key',exact:true})).toBeDisabled();
 await panel.getByRole('button',{name:'Cancel review',exact:true}).click();await expect(panel.getByRole('button',{name:'Approve reviewed connection key',exact:true})).toHaveCount(0);
 await panel.getByRole('button',{name:'Review key for dynamic-ui',exact:true}).click();await panel.getByRole('checkbox').check();await token.fill('c'.repeat(64));await panel.getByRole('button',{name:'Approve reviewed connection key',exact:true}).click();
 await expect(panel.locator('li').filter({hasText:'dynamic-ui'})).toContainText('approved');
 const discovery=page.locator('#server-discovery');await discovery.getByRole('button',{name:'Load discovery profiles',exact:true}).click();await expect(discovery.getByRole('button',{name:'Discover dynamic-ui',exact:true})).toBeVisible();
 await discovery.getByLabel('Discovery management token',{exact:true}).fill('c'.repeat(64));await discovery.getByRole('button',{name:'Discover dynamic-ui',exact:true}).click();await expect(discovery.getByText('Discovery observation · dynamic-ui',{exact:true})).toBeVisible();
 await token.fill('c'.repeat(64));await panel.getByRole('button',{name:'Revoke local connection dynamic-ui',exact:true}).click();await expect(panel.locator('li').filter({hasText:'dynamic-ui'})).toContainText('revoked');
 await discovery.getByRole('button',{name:'Load discovery profiles',exact:true}).click();await expect(discovery.getByRole('button',{name:'Discover dynamic-ui',exact:true})).toHaveCount(0);
 await expect(token).toHaveValue('');
});

test("connected discovery shows exact reviewed capability and only sends a disabled reviewed enrollment",async({page})=>{
  const profile="dynamic-fixture-capability", read="a".repeat(64), write="c".repeat(64), requests=[];
  const review={id:"11111111-1111-4111-8111-111111111111",revision:"b".repeat(64),profile_id:profile};
  const raw={connector_role:"stock-observer",storage_pool:"runner-data",storage_driver:"dir",cpu_millis_total:8000,
    ram_mib_total:16384,pool_mib_total:100000,pool_mib_used:20000};
  let capability;
  await page.route("**/admin/api/v1/onboarding",route=>route.fulfill({json:{mode:"read-only-onboarding-preflight",
    probe_enabled:false,enrollment_supported:false,capacity_qualified:false,profiles:[{id:profile}]}}));
  await page.route("**/admin/api/v1/onboarding/profiles/"+profile+"/discovery",route=>{
    const now=Date.now();
    return route.fulfill({json:{profile_id:profile,connection_revision:7,observed_at:new Date(now-1000).toISOString(),
      review_expires_at:new Date(now+120000).toISOString(),review:{...review,raw_pin:"must-not-be-sent"},
      identity:{observation_available:true,stored_binding_class:"no_match_observed"},guests:[],warnings:[],
      totals:{complete:true,cpu_millis:8000,ram_mib:16384,disk_mib:100000,disk_mib_used:20000},
      suggested_budget:{cpu_millis:6000,ram_mib:14336,disk_mib:70000,runners:0},
      connected_enrollment_capability:capability,
      blockers:["physical_capacity_scope_unqualified",...(capability?[]:["connected_enrollment_capability_unavailable"])]}});
  });
  await page.route("**/admin/api/v1/hosts",route=>{
    const request=route.request().postDataJSON();
    requests.push(request);
    return route.fulfill({status:201,json:{enrolled:true,name:request.name,review_recorded:true,review:request.review}});
  });
  await page.goto("/");
  const liveOverview = page.waitForResponse(response=>new URL(response.url()).pathname==="/admin/api/v1/overview");
  await page.getByLabel("Admin read token",{exact:true}).fill(read);
  await page.getByRole("button",{name:"Connect read-only",exact:true}).click();
  await page.getByRole("link",{name:"Servers",exact:true}).click();
  const discovery=page.locator("#server-discovery");
  await discovery.getByRole("button",{name:"Load discovery profiles",exact:true}).click();
  async function discover(){
    await discovery.getByLabel("Discovery management token",{exact:true}).fill(write);
    await discovery.getByRole("button",{name:"Discover "+profile,exact:true}).click();
  }
  const panel=discovery.getByRole("region",{name:"Reviewed connected enrollment capability"});
  const enroll=discovery.getByRole("button",{name:"Enroll this host",exact:true});
  await discover();
  await expect(discovery.getByText(/Guided enrollment unavailable.*could not be verified/)).toBeVisible();
  await expect(enroll).toHaveCount(0);
  await expect(panel).toHaveCount(0);

  capability={...raw,storage_driver:"zfs",pool_mib_used:99500};
  await discover();
  await expect(panel.getByText(/this does not qualify guarded Tier 1 scaling/)).toBeVisible();
  await expect(discovery.getByText(/leaves no safe runner budget/)).toBeVisible();
  await expect(enroll).toHaveCount(0);

  capability={...raw,private_key:"must-not-be-shown"};
  await discover();
  await expect(panel).toContainText("Connector role: stock-observer. Pool runner-data uses dir.");
  await expect(panel).toContainText("Pool 100,000 MiB total, 20,000 MiB used.");
  await expect(panel).toContainText("Placement remains disabled.");
  await expect(panel).not.toContainText("must-not-be-shown");
  await enroll.click();
  const submit=discovery.getByRole("button",{name:"Enroll host",exact:true});
  await expect(submit).toBeDisabled();
  await expect(discovery.getByLabel("Initial host mode")).toHaveCount(0);
  await expect(discovery.getByText(/Initial host mode: Disabled/)).toBeVisible();
  await discovery.getByLabel("New host name").fill("connected-fixture");
  await discovery.getByLabel("Budget CPU millicores").fill("2000");
  await discovery.getByLabel("Budget memory MiB").fill("4096");
  await discovery.getByLabel("Budget disk MiB").fill("10000");
  await discovery.getByLabel("Budget runners").fill("1");
  await discovery.getByLabel("Enrollment management token").fill(write);
  await submit.click();
  await expect(discovery.getByText(/enrolled using the reviewed discovery snapshot/)).toBeVisible();
  expect(requests).toEqual([{name:"connected-fixture", mode:"disabled", review,
    budget:{cpu_millis:2000,ram_mib:4096,disk_mib:10000,runners:1}}]);

  const overview = await (await liveOverview).json();
  const host = overview.hosts[0];
  const budget = {cpu_millis:2000,ram_mib:4096,disk_mib:10000,runners:1};
  await page.route("**/admin/api/v1/overview",route=>route.fulfill({json:{...overview,
    hosts:overview.hosts.map(entry=>entry.id===host.id?{...entry,mode:"disabled",budget}:entry)}}));
  await page.getByRole("button",{name:"Refresh snapshot",exact:true}).click();
  review.id="22222222-2222-4222-8222-222222222222";
  await discover();
  await enroll.click();
  await discovery.getByLabel("Enrollment target").selectOption(host.id);
  await expect(discovery.getByLabel("New host name")).toHaveCount(0);
  await discovery.getByLabel("Enrollment management token").fill(write);
  await discovery.getByRole("button",{name:"Re-enroll host",exact:true}).click();
  await expect(discovery.getByText(/re-enrolled using the reviewed discovery snapshot/)).toBeVisible();
  expect(requests[1]).toEqual({name:host.id,mode:"disabled",review,budget});
});

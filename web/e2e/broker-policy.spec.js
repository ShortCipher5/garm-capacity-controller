import { expect } from '@playwright/test';
import { test } from './fixtures.js';
test('local validation preserves editable policy draft; dispatched unknown blocks it', async ({page}) => {
 const id='11111111-1111-4111-8111-111111111111';
 let calls=0;
 await page.route('**/admin/api/v1/broker-policy',route=>{
  if(route.request().method()==='GET')return route.fulfill({json:{advisory_only:true,writes_enabled:true,policy:{revision:0,repositories:[]}}});
  calls++;return route.fulfill({status:503,json:{error:'unknown'}});
 });
 await page.goto('/');
 await page.getByLabel('Admin read token').fill('a'.repeat(64));
 await page.getByRole('button',{name:'Connect read-only'}).click();
 const panel=page.locator('#broker-policy');
 await panel.getByRole('button',{name:'Add repository',exact:true}).click();
 await panel.getByLabel('GARM repository UUID').fill(id);
 await panel.getByLabel('Repository runner cap').fill('');
 await expect(panel.getByLabel('Repository runner cap')).toHaveValue('');
 await panel.getByLabel('Repository runner cap').fill('8');
 await panel.getByText('Compare draft with last loaded policy',{exact:true}).click();
 await expect(panel.getByText('Draft edits are not submitted',{exact:false})).toBeVisible();
 await expect(panel.getByRole('table').getByRole('row').filter({hasText:'Repository runner cap'})).toContainText('8');
 expect(calls).toBe(0);
 await panel.getByRole('button',{name:'Save capacity policy',exact:true}).click();
 await expect(panel.getByRole('status')).toContainText('management token');
 await expect(panel.getByLabel('GARM repository UUID')).toBeEnabled();
 await expect(panel.getByLabel('Repository runner cap')).toHaveValue('8');
 expect(calls).toBe(0);
 await panel.getByRole('button',{name:'Add repository',exact:true}).click();
 await panel.getByLabel('GARM repository UUID').nth(1).fill(id);
 await panel.getByLabel('Separate management token').fill('c'.repeat(64));
 await panel.getByRole('button',{name:'Save capacity policy',exact:true}).click();
 await expect(panel.getByRole('status')).toContainText('Invalid repository policy (row 2): repository UUID is already used');
 await expect(panel.getByLabel('GARM repository UUID').nth(1)).toBeEnabled();
 expect(calls).toBe(0);
 await panel.getByLabel('GARM repository UUID').nth(1).fill('22222222-2222-4222-8222-222222222222');
 await panel.getByLabel('Separate management token').fill('c'.repeat(64));
 await panel.getByRole('button',{name:'Save capacity policy',exact:true}).click();
 await expect(panel.getByRole('status')).toContainText('not confirmed');
 await expect(panel.getByText('Saved revision 0 is not verified as current',{exact:false})).toBeVisible();
 await expect(panel.getByRole('table')).toHaveCount(0);
 await expect(panel.getByLabel('GARM repository UUID').first()).toBeDisabled();
 await expect(panel.getByText("Check concurrent edits")).toBeDisabled();
 await expect(panel.getByLabel('Separate management token')).toHaveValue('');
 expect(calls).toBe(1);
});

test('read-only policy supports unsaved local exploration without submission', async ({page}) => {
 const repo='11111111-1111-4111-8111-111111111111';
 const pool='22222222-2222-4222-8222-222222222222';
 let writes=0;
 await page.route('**/admin/api/v1/broker-policy',route=>{
  if(route.request().method()!=='GET'){writes++;return route.fulfill({status:405});}
  return route.fulfill({json:{advisory_only:true,writes_enabled:false,policy:{revision:3,repositories:[{id:repo,weight:1,max_runners:4,pools:[{id:pool,max_runners:4,warm_idle:1}]}]}}});
 });
 await page.goto('/');
 await page.getByLabel('Admin read token').fill('a'.repeat(64));
 await page.getByRole('button',{name:'Connect read-only'}).click();
 const panel=page.locator('#broker-policy');
 await expect(panel.getByText('No save is available.',{exact:false})).toBeVisible();
 await panel.getByLabel('Fairness weight').fill('2');
 await panel.getByLabel('Warm idle target').fill('3');
 await expect(panel.getByText('Draft soft pool idle targets combined: 3.',{exact:false})).toBeVisible();
 await panel.getByText('Compare draft with last loaded policy',{exact:true}).click();
 await expect(panel.getByRole('table').getByRole('row').filter({hasText:'Fairness weight'}).locator('td').last()).toHaveText('2');
 await expect(panel.getByRole('button',{name:'Save capacity policy'})).toHaveCount(0);
 await expect(panel.getByLabel('Separate management token')).toHaveCount(0);
 await panel.locator('form').evaluate(form=>form.requestSubmit());
 await panel.getByRole('button',{name:'Reload policy (discard edits)',exact:true}).click();
 await expect(panel.getByLabel('Fairness weight')).toHaveValue('1');
 await expect(panel.getByLabel('Warm idle target')).toHaveValue('1');
 expect(writes).toBe(0);
});

test('shared group disk and size ceilings survive review, save and reload', async ({page})=>{
 const repo='11111111-1111-4111-8111-111111111111';
 let saved={revision:3,repositories:[{id:repo,weight:1,max_runners:4,pools:[]}]}, writes=0;
 await page.route('**/admin/api/v1/broker-policy',route=>{
   if(route.request().method()==='GET') return route.fulfill({json:{advisory_only:true,writes_enabled:true,eligible_hosts:['build-a','build-b'],eligible_profiles:['small','heavy'],group_charges:{},policy:saved}});
   writes++;
   saved={...route.request().postDataJSON(),revision:saved.revision+1};
   return route.fulfill({json:{saved:true,advisory_only:true,revision:saved.revision}});
 });
 await page.goto('/');
 await page.getByLabel('Admin read token').fill('a'.repeat(64));
 await page.getByRole('button',{name:'Connect read-only'}).click();
 const panel=page.locator('#broker-policy');
 await panel.getByLabel('Scheduling priority').fill('8');
 await panel.getByRole('button',{name:'Add server group'}).click();
 await panel.getByLabel('Group name').fill('Build servers');
 await panel.getByLabel('CPU ceiling (millicores)').fill('4000');
 await panel.getByLabel('RAM ceiling (MiB)').fill('8192');
 await panel.getByLabel('Disk ceiling (MiB)').fill('24576');
 await panel.getByLabel('Runner slot ceiling').fill('4');
 await panel.getByLabel('heavy runner limit').fill('1');
 await panel.getByLabel('Server build-a').check();
 await panel.getByLabel('Server build-b').check();
 await panel.getByLabel('All pools of '+repo).check();
 await panel.getByText('Compare draft with last loaded policy',{exact:true}).click();
 await expect(panel.getByRole('row').filter({hasText:'Group policy'})).toContainText('24576');
 expect(writes).toBe(0);
 await panel.getByLabel('Separate management token').fill('c'.repeat(64));
 await panel.getByRole('button',{name:'Save capacity policy'}).click();
 await expect(panel.getByRole('status')).toContainText('Capacity policy saved');
 await panel.getByRole('button',{name:'Reload policy (discard edits)'}).click();
 await expect(panel.getByLabel('heavy runner limit')).toHaveValue('1');
 await expect(panel.getByLabel('small runner limit')).toHaveValue('');
 expect(saved.groups[0].profile_limits).toEqual({heavy:1});
 expect(saved.groups[0].limit.disk_mib).toBe(24576);
 expect(saved.repositories[0].priority).toBe(8);
 expect(writes).toBe(1);
});

test('prepared minimum requires independent commissioning and keeps unconfirmed withdrawal visible',async({page})=>{
 const id='11111111-1111-4111-8111-111111111111';
 const pool='22222222-2222-4222-8222-222222222222';
 const sibling='33333333-3333-4333-8333-333333333333';
 const policy={revision:2,repositories:[{id,weight:1,max_runners:2,pools:[pool,sibling].map(id=>({id,max_runners:1,warm_idle:0}))}]};
 await page.route('**/admin/api/v1/broker-policy',route=>route.fulfill({json:{
  advisory_only:true,writes_enabled:false,policy,concurrent_dir_pools:true,
  workflow_bound_pools:[pool,sibling],preparation_eligible_pools:[pool],pool_sizes:{[pool]:'medium'},
 }}));
 await page.goto('/');
 await page.getByLabel('Admin read token').fill('a'.repeat(64));
 const overview=page.waitForResponse(response=>new URL(response.url()).pathname==='/admin/api/v1/overview');
 await page.getByRole('button',{name:'Connect read-only'}).click();
 const json=await (await overview).json();
 await page.route('**/admin/api/v1/overview',async route=>{
  json.fleet_summary={...json.fleet_summary,dir_preparations:[{pool,host:'host-a',profile:'medium',size:{cpu_millis:2000,ram_mib:4096,disk_mib:8192},
   state:'withdrawing',reason:'target_zero',desired:0,effective:0,confirmed:0,held:1,desired_registered_idle:0,effective_registered_idle:0}]};
  await route.fulfill({json});
 });
 await page.getByRole('button',{name:'Refresh snapshot',exact:true}).click();
 const panel=page.locator('#broker-policy');
 await expect(panel.getByLabel('Warm idle target').first()).toBeDisabled();
 await expect(panel.getByLabel('Prepared minimum').last()).toBeDisabled();
 await expect(panel).toContainText('Preparation unavailable');
 const target=panel.getByLabel('Prepared minimum').first();
 await expect(target).toHaveValue('0');
 await target.fill('1');
 await panel.getByText('Compare draft with last loaded policy',{exact:true}).click();
 const change=panel.getByRole('row').filter({hasText:'Prepared minimum'});
 await expect(change.locator('td').last()).toHaveText('1');
 await expect(change.locator('td').nth(2)).toHaveText('0');
 const inventory=page.getByRole('region',{name:'Unregistered prepared capacity'});
 await expect(inventory).toContainText('desired 0 · effective 0 · confirmed 0 · held 1');
 await expect(inventory).toContainText('Withdrawal is unconfirmed');
 await panel.getByLabel('Pool runner cap').first().fill('0');
 await panel.getByRole('button',{name:'Clear prepared minimum'}).click();
 await expect(target).toHaveValue('0');
});

test("policy conflict retains the local weight and takes a newer cap without retrying",async({page})=>{
  let writes=0;
  await page.route("**/admin/api/v1/broker-policy",route=>{
    if(route.request().method()!=="GET"){writes++;return route.fulfill({status:409});}
    return route.fulfill({json:{advisory_only:true,writes_enabled:true,policy:{revision:3+writes,repositories:[
      {id:"11111111-1111-4111-8111-111111111111",weight:1,max_runners:4+writes,pools:[]}]}}});
  });
  await page.goto("/");
  await page.getByLabel("Admin read token").fill("a".repeat(64));
  await page.getByRole("button",{name:"Connect read-only"}).click();
  const panel=page.locator("#broker-policy");
  await panel.getByLabel("Fairness weight").fill("2");
  await panel.getByLabel("Separate management token").fill("c".repeat(64));
  await panel.getByText("Save capacity policy",{exact:true}).click();
  await expect(panel.getByText(/Policy changed. Reload/)).toBeVisible();
  await panel.getByText("Check concurrent edits").click();
  await panel.getByRole("checkbox",{name:/weight · original/}).check();
  await panel.getByText("Replace draft with current policy and chosen edits").click();
  await expect(panel.getByLabel("Fairness weight")).toHaveValue("2");
  await expect(panel.getByLabel("Repository runner cap")).toHaveValue("5");
  await expect(panel.getByLabel("Separate management token")).toHaveValue("");
  expect(writes).toBe(1);
});

import { expect } from '@playwright/test';
import { test } from './fixtures.js';

test('cancel review preserves unsent pool edits and audit reason without a write', async ({page})=>{
 let posts=0;
 const pool={id:'00000000-0000-4000-8000-000000000001',provider_name:'capacity',fingerprint:'f'.repeat(64),enabled:true,priority:0,max_runners:4,min_idle_runners:1,generation:1,tags:['linux']};
 await page.route('**/admin/api/v1/garm',route=>route.fulfill({status:200,json:{settings_available:true,writes_enabled:true,write_blocked:false,history:[],history_truncated:false,settings:{pools:[pool],repositories:[],writes_enabled:true}}}));
 await page.route('**/admin/api/v1/garm/**',route=>{posts++;return route.abort();});
 await page.goto('/');await page.getByLabel('Admin read token').fill('a'.repeat(64));await page.getByRole('button',{name:'Connect read-only'}).click();
 await page.getByRole('button',{name:'Load Garm settings'}).click();
 await page.getByLabel('Pool priority').fill('19');await page.getByLabel('Garm audit reason').fill('keep unsent review draft');
 await page.getByRole('button',{name:'Review Garm change'}).click();
 await expect(page.getByRole('heading',{name:'Review actual Garm change'})).toBeVisible();
 await expect(page.getByLabel('Pool priority')).toBeHidden();
 await page.getByLabel('Garm management write token').fill('disposable-not-sent');
 await page.getByRole('button',{name:'Cancel Garm review'}).click();
 await expect(page.getByLabel('Pool priority')).toHaveValue('19');
 await expect(page.getByLabel('Garm audit reason')).toHaveValue('keep unsent review draft');
 await page.getByRole('button',{name:'Review Garm change'}).click();
 await expect(page.getByText('priority: 19',{exact:true})).toBeVisible();
 await expect(page.getByLabel('Garm management write token')).toHaveValue('');
 await page.getByRole('button',{name:'Cancel Garm review'}).click();
 await page.getByRole('button',{name:'Discard draft and refresh Garm settings'}).click();
 await expect(page.getByLabel('Pool priority')).toHaveValue('0');
 await expect(page.getByLabel('Garm audit reason')).toHaveValue('');
 expect(posts).toBe(0);
});

for (const scenario of [
 {title:'ordinary edits keep an active pool enabled',enabled:true,disable:false,wanted:{priority:19,max_runners:6,min_idle_runners:2,tags:['linux','integration']}},
 {title:'ordinary edits keep a disabled pool disabled',enabled:false,disable:false,wanted:{priority:19,max_runners:6,min_idle_runners:2,tags:['linux','integration']}},
 {title:'explicit disable sends only enabled false',enabled:true,disable:true,wanted:{enabled:false}},
]) {
 test(scenario.title,async ({page})=>{
  const id='00000000-0000-4000-8000-000000000001';
  const pool={id,provider_name:'capacity',fingerprint:'f'.repeat(64),enabled:scenario.enabled,priority:0,max_runners:4,min_idle_runners:1,generation:1,tags:['linux']};
  await page.route('**/admin/api/v1/garm',route=>route.fulfill({status:200,json:{settings_available:true,writes_enabled:true,write_blocked:false,history:[],history_truncated:false,settings:{pools:[pool],repositories:[],writes_enabled:true}}}));
  await page.route('**/admin/api/v1/garm/pool',route=>route.fulfill({status:200,json:{recorded_confirmed:true}}));
  await page.goto('/');
  await page.getByLabel('Admin read token').fill('a'.repeat(64));
  await page.getByRole('button',{name:'Connect read-only'}).click();
  await page.getByRole('button',{name:'Load Garm settings'}).click();
  const disable=page.getByRole('checkbox',{name:'Disable pool (not a drain)'});
  if(scenario.enabled){
   await expect(disable).not.toBeChecked();
  }else{
   await expect(page.getByText('Pool is disabled. Enabling requires a separately qualified activation workflow.',{exact:true})).toBeVisible();
   await expect(disable).toHaveCount(0);
  }
  await expect(page.getByRole('option',{name:'Enabled',exact:true})).toHaveCount(0);
  if(scenario.disable){
   await disable.check();
  }else{
   await page.getByLabel('Pool priority').fill('19');
   await page.getByLabel('Maximum runners').fill('6');
   await page.getByLabel('Minimum idle runners').fill('2');
   await page.getByLabel('Future-runner tags, one per line').fill('linux\nintegration');
  }
  await page.getByLabel('Garm audit reason').fill('reviewed fixture change');
  await page.getByRole('button',{name:'Review Garm change'}).click();
  await expect(page.getByRole('heading',{name:'Review actual Garm change'})).toBeVisible();
  await expect(page.getByText('enabled: false',{exact:true})).toHaveCount(scenario.disable?1:0);
  await expect(page.getByText('enabled: true',{exact:true})).toHaveCount(0);
  const writeToken='b'.repeat(64); // distinct valid synthetic token; no real credential
  await page.getByLabel('Garm management write token').fill(writeToken);
  const [request]=await Promise.all([
   page.waitForRequest(r=>r.method()==='POST'&&new URL(r.url()).pathname==='/admin/api/v1/garm/pool'),
   page.getByRole('button',{name:'Apply reviewed Garm change'}).click(),
  ]);
  expect(await request.headerValue('authorization')).toBe(`Bearer ${writeToken}`);
  expect(request.postDataJSON()).toMatchObject({target:id,pool:scenario.wanted});
  expect(request.postDataJSON().pool).toEqual(scenario.wanted);
  await expect(page.getByText(/Operation recorded as confirmed/)).toBeVisible();
 });
}

import {expect} from '@playwright/test';import {test} from './fixtures.js';
const token='d'.repeat(64),digest='b'.repeat(64),fingerprint='SHA256:'+'a'.repeat(43);
const config={address:'192.0.2.20',port:22,user:'inventory',credential_ref:'key',host_key:'ssh-ed25519 public-test-key'};
async function open(page){await page.goto('/');await page.getByLabel('Admin read token').fill('a'.repeat(64));await page.getByRole('button',{name:'Connect read-only'}).click();await page.getByRole('link',{name:'Servers',exact:true}).click();await page.locator('#ssh-target-registration > summary').click();await page.getByLabel('SSH target-management token').fill(token);await page.getByRole('button',{name:'Load permitted server scopes'}).click();await page.getByLabel('Server credential alias').selectOption('key');await page.getByLabel('New server ID').fill('new');await page.getByLabel('Server IP address').fill(config.address);await page.getByLabel('Server SSH user').fill(config.user);await page.getByLabel('Verified public SSH host key').fill(config.host_key);}
async function review(page){await page.getByLabel('SSH target-management token').fill(token);await page.getByRole('button',{name:'Review new SSH server'}).click();await expect(page.getByText(fingerprint,{exact:true})).toBeVisible();}
function response(body){return {target:{id:body.target_id,...body.config,host_key_fingerprint:fingerprint,review_digest:digest},saved:body.action==='approve'}}
const scopes={key:{networks:['192.0.2.0/24'],users:['inventory'],ports:[22]}};
test('new SSH server configuration explicitly reviews exact pairing and invalidates on edit',async({page})=>{
 const approvals=[];await page.route('**/admin/api/v1/ssh-targets',route=>{if(route.request().method()==='GET')return route.fulfill({json:{scopes,targets:[]}});const body=route.request().postDataJSON();if(body.action==='approve')approvals.push(body);return route.fulfill({json:response(body)});});
 await open(page);await expect(page.getByLabel('SSH target-management token')).toHaveValue('');await review(page);await expect(page.getByRole('button',{name:'Save approved SSH server'})).toBeDisabled();await page.getByLabel('Approve new SSH server identity').check();await page.getByLabel('Server IP address').fill('192.0.2.21');await expect(page.getByRole('button',{name:'Save approved SSH server'})).toHaveCount(0);
 await review(page);await page.getByLabel('Approve new SSH server identity').check();await page.getByLabel('SSH target-management token').fill(token);await page.getByRole('button',{name:'Save approved SSH server'}).click();await expect(page.getByText(/SSH target saved/)).toBeVisible();expect(approvals).toHaveLength(1);expect(approvals[0].config.address).toBe('192.0.2.21');expect(approvals[0].review_digest).toBe(digest);expect(approvals[0].verified_host_key).toBe(true);await expect(page.getByLabel('SSH target-management token')).toHaveValue('');
});
test('cancelling pending approval preserves uncertainty and ignores late success',async({page})=>{
 let finish;const pending=new Promise(r=>finish=r);let started=false;
 await page.route('**/admin/api/v1/ssh-targets',async route=>{if(route.request().method()==='GET')return route.fulfill({json:{scopes,targets:[]}});const body=route.request().postDataJSON();if(body.action==='approve'){started=true;await pending;}await route.fulfill({json:response(body)}).catch(()=>{});});
 await open(page);await review(page);await page.getByLabel('Approve new SSH server identity').check();await page.getByLabel('SSH target-management token').fill(token);await page.getByRole('button',{name:'Save approved SSH server'}).click();await expect.poll(()=>started).toBe(true);await page.getByRole('button',{name:'Cancel server configuration'}).click();finish();await expect(page.getByText(/Approval may already have saved/)).toBeVisible();await expect(page.getByLabel('New server ID')).toHaveCount(0);await expect(page.getByText(/SSH target saved/)).toHaveCount(0);await expect(page.getByLabel('SSH target-management token')).toHaveValue('');
});

test('reviewed target revocation clears selection and does not contact inventory',async({page})=>{
 const target={id:'saved',...config,host_key_fingerprint:fingerprint,review_digest:digest};const revocations=[];let probes=0;
 await page.route('**/admin/api/v1/ssh-inventory',route=>{probes++;return route.abort()});
 await page.route('**/admin/api/v1/ssh-targets',route=>{if(route.request().method()==='GET')return route.fulfill({json:{scopes,targets:[target]}});const body=route.request().postDataJSON();revocations.push(body);return route.fulfill({json:{target_id:body.target_id,review_digest:body.review_digest,revoked:true}})});
 await open(page);await page.getByLabel('Target to revoke').selectOption('saved');await expect(page.getByRole('button',{name:'Revoke local SSH permission'})).toBeDisabled();await page.getByLabel('Confirm local SSH revocation').check();await page.getByLabel('SSH target-management token').fill(token);await page.getByRole('button',{name:'Revoke local SSH permission'}).click();await expect(page.getByText(/Local inventory permission revoked/)).toBeVisible();await expect(page.getByLabel('Target to revoke')).toHaveValue('');expect(revocations).toHaveLength(1);expect(revocations[0].confirm_revoke).toBe(true);expect(revocations[0].review_digest).toBe(digest);expect(revocations[0].config).toBeUndefined();expect(probes).toBe(0);
});
test('closing pending revocation reports uncertainty after reopening',async({page})=>{
 const target={id:'saved',...config,host_key_fingerprint:fingerprint,review_digest:digest};let finish;const pending=new Promise(r=>finish=r);let started=false;
 await page.route('**/admin/api/v1/ssh-targets',async route=>{if(route.request().method()==='GET')return route.fulfill({json:{scopes,targets:[target]}});const body=route.request().postDataJSON();started=true;await pending;await route.fulfill({json:{target_id:body.target_id,review_digest:body.review_digest,revoked:true}}).catch(()=>{})});
 await open(page);await page.getByLabel('Target to revoke').selectOption('saved');await page.getByLabel('Confirm local SSH revocation').check();await page.getByLabel('SSH target-management token').fill(token);await page.getByRole('button',{name:'Revoke local SSH permission'}).click();await expect.poll(()=>started).toBe(true);await page.locator('#ssh-target-registration > summary').click();finish();await page.locator('#ssh-target-registration > summary').click();await expect(page.getByText(/Revocation may already have saved/)).toBeVisible();await expect(page.getByLabel('Target to revoke')).toHaveCount(0);await expect(page.getByLabel('SSH target-management token')).toHaveValue('');
});
test('replacement explicitly binds the old target and clears stale review on selection',async({page})=>{
 const replacements=[];const old={id:'saved',...config,host_key_fingerprint:fingerprint,review_digest:'c'.repeat(64)};
 await page.route('**/admin/api/v1/ssh-targets',route=>{if(route.request().method()==='GET')return route.fulfill({json:{scopes,targets:[old]}});const body=route.request().postDataJSON();if(body.action==='replace')replacements.push(body);return route.fulfill({json:{...response(body),saved:['approve','replace'].includes(body.action)}})});
 await open(page);await review(page);await page.getByLabel('Target to replace').selectOption('saved');await expect(page.getByRole('button',{name:'Replace approved SSH server'})).toHaveCount(0);
 await review(page);await expect(page.getByRole('button',{name:'Replace approved SSH server'})).toBeDisabled();await page.getByLabel('Approve new SSH server identity').check();await page.getByLabel('SSH target-management token').fill(token);await page.getByRole('button',{name:'Replace approved SSH server'}).click();await expect(page.getByText(/Local SSH target replaced atomically/)).toBeVisible();expect(replacements).toHaveLength(1);expect(replacements[0].old_target_id).toBe('saved');expect(replacements[0].old_review_digest).toBe(old.review_digest);expect(replacements[0].confirm_replace).toBe(true);await expect(page.getByLabel('Target to replace')).toHaveValue('');await expect(page.getByLabel('Target to revoke').locator('option[value="saved"]')).toHaveCount(0);
});
test('revoking selected replacement clears reviewed state',async({page})=>{
 const old={id:'saved',...config,host_key_fingerprint:fingerprint,review_digest:'c'.repeat(64)};
 await page.route('**/admin/api/v1/ssh-targets',route=>{if(route.request().method()==='GET')return route.fulfill({json:{scopes,targets:[old]}});const body=route.request().postDataJSON();return route.fulfill({json:body.action==='revoke'?{target_id:body.target_id,review_digest:body.review_digest,revoked:true}:response(body)})});
 await open(page);await page.getByLabel('Target to replace').selectOption('saved');await review(page);await page.getByLabel('Target to revoke').selectOption('saved');await page.getByLabel('Confirm local SSH revocation').check();await page.getByLabel('SSH target-management token').fill(token);await page.getByRole('button',{name:'Revoke local SSH permission'}).click();await expect(page.getByText(/Local inventory permission revoked/)).toBeVisible();await expect(page.getByLabel('Target to replace')).toHaveValue('');await expect(page.getByRole('button',{name:'Replace approved SSH server'})).toHaveCount(0);await expect(page.getByLabel('Approve new SSH server identity')).toHaveCount(0);
});
test('cancelling pending replacement reports uncertainty and ignores late response',async({page})=>{
 let finish;const pending=new Promise(r=>finish=r);let started=false;const old={id:'saved',...config,host_key_fingerprint:fingerprint,review_digest:'c'.repeat(64)};
 await page.route('**/admin/api/v1/ssh-targets',async route=>{if(route.request().method()==='GET')return route.fulfill({json:{scopes,targets:[old]}});const body=route.request().postDataJSON();if(body.action==='replace'){started=true;await pending}try{await route.fulfill({json:{...response(body),saved:body.action==='replace'}})}catch{}});
 await open(page);await page.getByLabel('Target to replace').selectOption('saved');await review(page);await page.getByLabel('Approve new SSH server identity').check();await page.getByLabel('SSH target-management token').fill(token);await page.getByRole('button',{name:'Replace approved SSH server'}).click();await expect.poll(()=>started).toBe(true);await page.getByRole('button',{name:'Cancel server configuration'}).click();finish();await expect(page.getByText(/Approval may already have saved/)).toBeVisible();await expect(page.getByText(/Local SSH target replaced atomically/)).toHaveCount(0);await expect(page.getByLabel('SSH target-management token')).toHaveValue('');
});

test("commissioning handoff opens Add Server after its own sign-in", async ({page}) => {
  const writes=[];
  page.on("request", req => { if(req.method()==="POST") writes.push(new URL(req.url()).pathname); });
  await page.goto("/#ssh-target-registration");
  await expect(page.getByLabel("Admin read token")).toHaveValue("");
  await page.getByLabel("Admin read token").fill("a".repeat(64));
  await page.getByRole("button",{name:"Connect read-only"}).click();
  const setup=page.locator("#ssh-target-registration");
  await expect(setup).toHaveAttribute("open","");
  await expect(setup.getByLabel("SSH target-management token")).toHaveValue("");
  expect(writes).toEqual([]);
});

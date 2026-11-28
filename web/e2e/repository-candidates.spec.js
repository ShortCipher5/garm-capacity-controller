import {expect} from '@playwright/test';
import {test} from './fixtures.js';
test('operator discovers and reviews a new installation repository without registration or writes',async({page})=>{
 let reads=0;
 await page.route('**/admin/api/v1/overview',async r=>{const upstream=await r.fetch();await r.fulfill({response:upstream,json:{...await upstream.json(),repository_catalog_available:true}})});
 await page.route('**/admin/api/v1/repository-candidates',async r=>{reads++;expect(r.request().method()).toBe('GET');expect(r.request().headers().authorization).toBe('Bearer '+'a'.repeat(64));await r.fulfill({json:{registration_available:false,repositories:[{github_id:'9007199254740993',owner:'demo',name:'new-project'}]}})});
 await page.goto('/');await page.getByLabel('Admin read token').fill('a'.repeat(64));await page.getByRole('button',{name:'Connect read-only'}).click();
 const panel=page.getByRole('region',{name:'GitHub repository onboarding'});
 await expect(panel).toBeVisible();expect(reads).toBe(0);
 await panel.getByRole('button',{name:'Discover GitHub repositories'}).click();
 await panel.getByLabel('GitHub repository',{exact:true}).selectOption('9007199254740993');
 await expect(panel.getByRole('heading',{name:'demo/new-project'})).toBeVisible();await expect(panel).toContainText('Immutable GitHub repository ID: 9007199254740993');await expect(panel).toContainText('pool attachment and live scaling are not enabled');expect(reads).toBe(1);
});

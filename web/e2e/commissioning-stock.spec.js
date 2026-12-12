import {chromium,expect,test} from "@playwright/test";
import {execFile,spawn} from "node:child_process";
import {createInterface} from "node:readline";
import {once} from "node:events";
import {fileURLToPath} from "node:url";
import {join} from "node:path";
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {promisify} from "node:util";

for (const [scopeCount, title, goTest] of [
  [2, "prepares two returned disabled pools and signed first-generation activations on the original ledger", "TestTwoNewHostsAndReturnedStockPoolsReachOriginalWriterActivation"],
  [4, "commissions both repositories on each of two hosts and restores the four original pool receipts", "TestFourFreshStockPoolsReachOriginalWriterActivation"]
]) {
test(title, async () => {
  test.setTimeout(240000);
  const cwd=fileURLToPath(new URL("../../",import.meta.url));
  const dir=await mkdtemp(join(tmpdir(),"commissioning-browser-"));
  const binary=join(dir,"fixture");
  await promisify(execFile)(process.env.GO_BINARY||"go",["test","-c","-o",binary,"./internal/adminview"],{cwd});
  const fixture=spawn(binary,["-test.v","-test.timeout","180s","-test.run","^"+goTest+"$"],{
    cwd,stdio:["pipe","pipe","inherit"], env:{...process.env,GARM_COMMISSIONING_BROWSER_ASSETS:process.env.GARM_E2E_ASSET_DIR||join(cwd,"web","dist")}
  });
  const done=once(fixture,"exit");
  let browser,page,log="";
  const checked=[], scopes=[];
  try {
    for await(const line of createInterface({input:fixture.stdout})) {
      if(!line.startsWith("Commissioning browser ")) {log+=line+"\n";continue;}
      const {phase,url,spki,host,repo,pool,selection}=JSON.parse(line.slice("Commissioning browser ".length));
      if (!browser) {
        browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||undefined,args:["--ignore-certificate-errors-spki-list="+spki]});
        page=await browser.newPage();
        page.setDefaultTimeout(12000);
      }
      if(page.url()==="about:blank" || new URL(page.url()).origin!==url) {
        await page.goto(url);
        await page.getByLabel("Admin read token").fill("a".repeat(64));
        await page.getByRole("button",{name:"Connect read-only"}).click();
      }
      if(phase==="route") {
        scopes.push({repo,host});
        const panel=page.getByRole("region",{name:"Manage repositories"});
        await panel.getByRole("combobox").first().selectOption(repo);
        await panel.getByRole("button",{name:"Inspect repository lifecycle"}).click();
        if (selection) await panel.getByLabel("Commissioned pool on server").selectOption(selection);
        await panel.getByRole("button",{name:"Prepare new pool for writer activation"}).click();
        const form=panel.getByRole("form",{name:"Confirm repository lifecycle action"});
        await expect(form).toContainText(host);
        await expect(form).toContainText(pool);
        await expect(form).toContainText("stock template "+(selection?13:12));
        await form.getByLabel("Audit reason").fill("Review original for separate fixture writer activation");
        await form.getByLabel("Management write token").fill("b".repeat(64));
        await form.getByRole("button",{name:"Apply reviewed action"}).click();
        const prepared=panel.getByText(/Writer activation receipt \d+ for pool/);
        await expect(prepared).toContainText(pool);
        await expect(prepared).toContainText("Keep this native GARM pool disabled");
      } else if (phase==="group") {
        const panel=page.locator("#broker-policy");
        await panel.getByRole("button",{name:"Reload policy (discard edits)"}).click();
        await panel.getByRole("button",{name:"Add server group"}).click();
        await panel.getByLabel("Group name").fill("shared-new-hosts");
        for(const [label,limit] of [["CPU ceiling (millicores)","2000"],["RAM ceiling (MiB)","4096"],["Disk ceiling (MiB)","8192"],["Runner slot ceiling","2"]]) await panel.getByLabel(label).fill(limit);
        for(const s of scopes) {
          await panel.getByLabel("Server "+s.host,{exact:true}).check();
          await panel.getByLabel("All pools of "+s.repo,{exact:true}).check();
        }
        await panel.getByLabel("Separate management token").fill("b".repeat(64));
        await panel.getByRole("button",{name:"Save capacity policy"}).click();
        await expect(panel.getByRole("status")).toContainText("saved");
      } else if (phase==="birth") {
        await page.getByRole("button",{name:"Load mappings and saved sizes"}).click();
        await page.getByLabel("Configured pool template").selectOption(selection||host);
        await page.getByLabel("Saved runner size").selectOption("small");
        await page.getByRole("button",{name:"Review first-birth scope"}).click();
        const form=page.locator("form").filter({has:page.getByRole("button",{name:"Prepare first-birth scope",exact:true})});
        await expect(form).toContainText(pool);
        await expect(form).toContainText(repo);
        await form.getByLabel("Separate management token").fill("b".repeat(64));
        await form.getByRole("button",{name:"Prepare first-birth scope",exact:true}).click();
        await expect(page.getByRole("status").filter({hasText:/First-birth receipt [a-f0-9]{64} recorded/})).toBeVisible();
        await page.getByRole("button",{name:"Load mappings and saved sizes"}).click();
        const receipt=page.locator("details").filter({has:page.getByText("First-birth activation document · "+host+" · "+pool,{exact:true})});
        await receipt.locator("summary").click();
        const original=JSON.parse(await receipt.locator("pre").innerText());
        expect(original.scope).toMatchObject({host,repository_id:repo,pool_id:pool});
        expect(original.receipt_sha256).toMatch(/^[a-f0-9]{64}$/);
      } else if (phase==="pending") {
        const panel=page.getByRole("region",{name:"Commissioned pools"});
        await panel.getByRole("button",{name:"Load commissioned pools"}).click();
        const row=panel.getByRole("row").filter({hasText:pool});
        await expect(row).toContainText(host);
        const handoff=row.getByText(/the GARM administrator enables native pool/);
        await expect(handoff).toContainText(pool);
        await expect(handoff).toContainText(repo);
        await expect(handoff).toContainText("minimum idle runners set to 0");
      } else {throw Error("Unexpected stage "+phase);}
      checked.push([phase,pool]);
      fixture.stdin.write("applied "+phase+" "+pool+"\n");
    }
    const [code]=await done;
    expect(code,log).toBe(0);
    expect(checked.map(([stage])=>stage)).toEqual([...Array(scopeCount).fill("route"),"group",...Array(scopeCount).fill("birth"),"pending"]);
    expect(new Set(checked.map(([,pool])=>pool)).size).toBe(scopeCount);
  } catch (error) { if(page) console.error((await page.locator("body").innerText()).slice(0,7500));throw error;
  } finally {fixture.stdin.end();fixture.kill();await browser?.close();await rm(dir,{recursive:true,force:true});}
});
}

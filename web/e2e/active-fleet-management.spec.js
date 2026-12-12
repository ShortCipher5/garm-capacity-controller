import {chromium, expect, test} from "@playwright/test";
import {execFile, spawn} from "node:child_process";
import {once} from "node:events";
import {mkdtemp, readFile, rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {createInterface} from "node:readline";
import * as tls from "node:tls";
import {fileURLToPath} from "node:url";
import {promisify} from "node:util";

test("active writer browser manages placements and recovers the original policy receipt after reconnect",async()=>{
  test.setTimeout(180000);
  const directory = await mkdtemp(join(tmpdir(),"writer-browser-"));
  let fixture,browser;
  const trusted = tls.getCACertificates("default");
  try {
    const binary=join(directory,"fixture");
    const cwd=fileURLToPath(new URL("../../",import.meta.url));
    await promisify(execFile)(process.env.GO_BINARY || "go",["test","-c","-tags","fleet_browser_fixture","-o",binary,"./cmd/capacity-tier1-writer"],{cwd});
    fixture=spawn(binary,["-test.run","^TestServeFleetBrowserFixture$","-test.v","-test.timeout","150s"],{cwd,stdio:["pipe","pipe","inherit"],
      env:{...process.env,GARM_FLEET_BROWSER_ASSETS:process.env.GARM_E2E_ASSET_DIR || join(cwd,"web","dist")}});
    let info;
    const lines=createInterface({input:fixture.stdout});
    for await(const line of lines) {
      if(line.startsWith("Writer browser fixture ")) {info=JSON.parse(line.slice("Writer browser fixture ".length));break;}
      if(line.includes("FAIL")) throw new Error(line);
    }
    expect(info?.url).toMatch(/^https:\/\/127\.0\.0\.1:\d+$/);
    // Trust only this ephemeral CA in Playwright's client-certificate TLS proxy.
    tls.setDefaultCACertificates([...trusted, await readFile(info.ca,"utf8")]);
    browser=await chromium.launch({args:[`--ignore-certificate-errors-spki-list=${info.spki}`],...(process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH}:{})});
    const context=await browser.newContext({clientCertificates:[{origin:info.url,certPath:info.cert,keyPath:info.key}]});
    const page=await context.newPage();
    const read="a".repeat(64),write="b".repeat(64);
    async function connect() {
      await page.goto(info.url);
      await page.getByLabel("Admin read token").fill(read);
      await page.getByRole("button",{name:"Connect read-only"}).click();
      await expect(page.getByRole("heading",{name:"Allocation overview"})).toBeVisible();
    }
    await connect();
    await expect(page.locator("#ssh-target-registration")).toHaveCount(0);
    await expect(page.getByRole("button",{name:"Load discovery profiles"})).toHaveCount(0);
    for (const title of ["Prepare a server","Prepare a repository"]) {
      const handoff=page.locator("details").filter({has:page.locator("summary",{hasText:title})});
      await handoff.locator("summary").click();
      const link=handoff.getByRole("link",{name:"Open commissioning console"});
      await expect(link).toHaveAttribute("href",info.commissioning+"/#ssh-target-registration");
      await expect(link).toHaveAttribute("rel","noopener noreferrer");
      const opened=context.waitForEvent("page");
      await link.click();
      const other=await opened;
      await expect(other.locator("body")).toHaveText("Commissioning sign-in fixture");
      expect(await other.evaluate(()=>window.opener===null)).toBe(true);
      await other.close();
    }
    const scopes=page.getByRole("region",{name:"Commissioned pools"});
    const reviewResponse=page.waitForResponse(r=>new URL(r.url()).pathname==="/admin/api/v1/fleet-scopes");
    await scopes.getByRole("button",{name:"Load commissioned pools"}).click();
    const initial=await (await reviewResponse).json();
    const selected=initial.scopes.find(s=>s.host==="host-a" && s.status==="ready_to_enable");
    expect(selected?.pool_limit).toBe(0);
    const row=scopes.getByRole("row").filter({hasText:selected.pool_id});
    await row.getByRole("button",{name:"Review pool capacity"}).click();
    const form=scopes.getByRole("form",{name:"Enable commissioned pool"});
    await expect(form.getByText(selected.pool_id,{exact:true})).toBeVisible();
    await form.getByRole("button",{name:"Cancel"}).click();
    await expect(form).toHaveCount(0);
    await row.getByRole("button",{name:"Review pool capacity"}).click();
    await form.getByLabel("New pool runner limit").fill("1");
    await form.getByLabel("Audit reason").fill("initial capacity for commissioned pool");
    await form.getByLabel("Management write token").fill(write);
    const saved=page.waitForResponse(r=>new URL(r.url()).pathname==="/admin/api/v1/fleet-policy" && r.request().method()==="POST");
    await form.getByRole("button",{name:"Enable pool placements"}).click();
    const response=await saved;
    expect(response.status()).toBe(200);
    expect(response.request().postDataJSON().scope_change).toEqual({host:selected.host,group_id:selected.group_id,repository_id:selected.repository_id,pool_id:selected.pool_id,revision:initial.revision,max_runners:1,review_sha256:selected.review_sha256,reason:"initial capacity for commissioned pool"});
    await expect(scopes.getByRole("status")).toContainText("Pool capacity enabled");
    await scopes.getByRole("button",{name:"Load commissioned pools"}).click();
    await expect(row).toContainText("Placements enabled");
    const history=page.locator('#servers [data-host="host-a"] .fleet-observation-panel');
    await history.getByText("Whole-server and runner history",{exact:true}).click();
    const os=history.getByRole("region",{name:"Whole-server observation history"});
    await expect(os.getByText("37.5 %",{exact:true})).toBeVisible();
    await expect(os.getByRole("group",{name:"CPU non-idle history chart"})).toBeVisible();
    await os.getByRole("combobox",{name:"Server metric"}).selectOption("read");
    await expect(os.getByText("2 MiB/s",{exact:true})).toBeVisible();
    await os.getByRole("combobox",{name:"Server metric"}).selectOption("ioPressure");
    await expect(os.getByText("4.25 %",{exact:true})).toBeVisible();
    await expect(history.getByRole("region",{name:"Recorded runner history"}).getByText("0 slots",{exact:true})).toBeVisible();
    const ledgerHistory=history.getByRole("region",{name:"Recorded runner history"});
    await ledgerHistory.getByRole("combobox").selectOption("reservedRAM");
    await expect(ledgerHistory.getByText("0 MiB",{exact:true})).toBeVisible();
    const manager=page.locator("#management");
    await manager.getByLabel("Policy control").selectOption("host_metadata");
    await manager.getByLabel("Operator label").fill("Scheduled fleet");
    await manager.getByLabel("Audit reason").fill("reviewed display label");
    await manager.getByRole("button",{name:"Review change"}).click();
    await manager.getByLabel("Management write token",{exact:true}).fill(write);
    await page.evaluate(()=>{
      const original=window.fetch.bind(window);
      window.fetch=async(...args)=>{
        const response=await original(...args);
        if(args[0]==="/admin/api/v1/fleet-policy" && response.ok) {
          window.fetch=original;
          throw new TypeError("Fixture lost committed writer response");
        }
        return response;
      };
    });
    const writes=[];
    page.on("request",req=>{if(new URL(req.url()).pathname==="/admin/api/v1/fleet-policy" && req.method()==="POST")writes.push(req.postDataJSON());});
    await manager.getByRole("button",{name:"Apply reviewed change"}).click();
    await expect(manager.getByLabel("Original policy request ID")).toHaveValue(/^[0-9a-f]{64}$/);
    await connect();
    await manager.getByLabel("Receipt management token").fill(write);
    await manager.getByRole("button",{name:"Check original policy receipt"}).click();
    await expect(manager.getByText(/The active writer recorded request/)).toBeVisible();
    expect(writes).toHaveLength(1);
    await expect(page.locator("#servers [data-host]").first().getByRole("heading",{name:/Scheduled fleet/})).toBeVisible();

    const repositories=page.locator("#garm-management");
    await repositories.getByRole("button",{name:"Load linked repositories"}).click();
    await repositories.getByRole("button",{name:"Inspect repository lifecycle"}).click();
    for(const action of ["Pause new repository placements","Resume repository placements"]) {
      await repositories.getByRole("button",{name:action}).click();
      const confirm=repositories.getByRole("form",{name:"Confirm repository lifecycle action"});
      await confirm.getByLabel("Audit reason").fill("operator policy review");
      await confirm.getByLabel("Management write token").fill(write);
      await confirm.getByRole("button",{name:"Apply reviewed action"}).click();
      await expect(confirm).toHaveCount(0);
    }
    await expect(repositories.getByRole("button",{name:"Pause new repository placements"})).toBeVisible();
    expect(writes.map(req=>req.repository_change?.action).filter(Boolean)).toEqual(["pause","resume"]);
  } finally {
    await browser?.close();
    tls.setDefaultCACertificates(trusted);
    if(fixture && fixture.exitCode===null && fixture.signalCode===null) {
      const ended=once(fixture,"exit");
      fixture.stdin.end();
      await ended;
    }
    await rm(directory,{recursive:true,force:true});
  }
});

import {test} from "./fixtures.js";
import {expect} from "@playwright/test";

test("daily operations across four fictional repository routes",async({page})=>{
  test.setTimeout(180000);
  page.setDefaultTimeout(30000);
  const prefix=process.env.DAILY_CAPTURE;
  const errors=[];
  page.on("pageerror",e=>errors.push(e.message));
  const repositories=["compiler","mobile","website","docs"].map((name,i)=>({name,owner:"orchard",id:String(i+11),owner_id:"1"}));
  const at=(seconds=0)=>new Date(Date.now()-seconds*1000).toISOString();
  let changed=false;
  const size=(cpu,runners=1)=>({cpu_millis:cpu*1000,ram_mib:cpu*2048,disk_mib:cpu*10240,runners});
  const names=["atlas","birch","cedar"];
  const hosts=names.map((id,i)=>({id,mode:"enabled",budget:size([12,4,8][i],4),allocated:size([4,4,1][i],[1,2,1][i]),
    detected:size([14,6,10][i],5),backend_binding_status:"bound_observation",observation_fresh:true,new_claims_paused:false,
    last_observed_healthy:true,observed_at:at(5),observation_valid_until:at(-180),
    runner_states:{active:1,idle:0,held:i===1?1:0,provisioning:0,retiring:0,reserved:0,other:0},
    runner_disk_health:[{storage_pool:"builds",state:"current",observed_at:at(5),expires_at:at(-180),
      total_bytes:"900000000000",available_bytes:"450000000000",total_inodes:"1000000",available_inodes:i===1?"20000":"570000"}]}));
  // Current OS telemetry must never promote an unverified backend observation.
  hosts[0].writer_rollout="full_policy";
  hosts[1].writer_rollout="successor_approval";
  hosts[2].observation_fresh=false;
  hosts[2].new_claims_paused=true;
  delete hosts[2].runner_disk_health;
  const pools=hosts.map((h,i)=>({id:"pool-"+i,budget:h.budget,allocated:h.allocated,hosts:[h.id]}));
  const global={budget:size(24,12),allocated:size(9,4)};
  const groups=[{id:"production",name:"Builds",hosts:names.slice(0,2),pools:["pool-0","pool-1"],limit:size(8,4),charged:size(8,3)},
    {id:"web",name:"Web",hosts:["cedar"],pools:["pool-2"],limit:size(8,4),charged:size(1,1)}].map(g=>({...g,live_allocated_runners:g.charged.runners,controller_max_runners:4}));
  const overview={mode:"experimental-ledger",management_enabled:false,policy_revision:"a".repeat(64),experimental_provisioning_enabled:true,
    epoch:1,admission_ready:true,immutable_execution_plans:4,legacy_unplanned_reservations:0,legacy_source_preparations:0,
    repository_catalog_available:true,ci_health_available:true,global,hosts,pools,states:{},events:[{at:at(100),sequence:8,kind:"policy_updated"}],
    fleet_summary:{policy_repositories:3,scaling_groups:2,recent_waits:[{repository_id:"11",job_id:"101",workflow_id:"5",host:"atlas",
      pool:"pool-0",operation_id:"demo",reason:"group_cpu",request_key:"demo",observed_at:at(15)}]}};
  const route=(path,fn)=>page.route("**/admin/api/v1/"+path,r=>r.fulfill({json:fn(r.request().url())}));
  await route("overview",()=>({...overview,observed_at:at()}));
  await route("scaling-summary",()=>({observed_at:at(),upstream_observed_at:at(),policy_revision:overview.policy_revision,broker_policy_revision:3,
    global,hosts,groups,upstream_garm_available:true,repositories:pools.map((p,i)=>({
      repository_id:"repo-"+i,owner:"orchard",name:repositories[i].name,controller_max_runners:4,controller_weight:1,
      live_allocated_runners:p.allocated.runners,pools:[{pool_id:p.id,controller_max_runners:4,controller_warm_idle:0,
        upstream_state:"observed",upstream_garm:{enabled:true,max_runners:4,min_idle_runners:0,priority:1},size_profile:["heavy","medium","small"][i],
        size_profile_resources:size([4,2,1][i]),ledger_charged:p.allocated,ledger_budget:p.budget,live_allocated_runners:p.allocated.runners}]}))}));
  await route("github-repository-catalog**",url=>{
    const repository=repositories.find(r=>url.endsWith("/"+r.id));
    if(changed&&!repository)return {registration_available:false,repositories:[repositories[0],repositories[1],{...repositories[2],name:"portal"}]};
    return {registration_available:false,...(repository?{repository,archived:false,disabled:false}:{repositories})};
  });
  await route("server-observations/**",url=>Array.from({length:6},(_,j)=>({sampled_at:at(60-j*10),os:{
    observed_unix_ms:Date.parse(at(60-j*10)),cpu_nonidle_bp:(url.includes("birch")?8800:3500)+j*110,
    ram_kib:12000000,available_ram_kib:url.includes("birch")?850000:6900000,root_kib:90000000,available_root_kib:45000000}})));
  await route("ci-health",()=>{
    const now=Date.now();
    const date=n=>new Date(now-n*1000).toISOString();
    const span=n=>({basis:"observed_endpoints",nanoseconds:String(n*1e9)});
    const attempts=Array.from({length:24},(_,i)=>{
      const status=i<3?"queued":i<6?"running":"completed";
      return {source:"fixture",repository_id:repositories[i%3].id,workflow_id:String(5+i%3),run_id:String(i+11),attempt:"1",
        observed_at:date(i<6?1:i*12500),status,jobs:[{id:String(101+i),status,steps:[],...(i<3?{waiting:span([2110,416,190][i])}:
          i<6?{elapsed:span(i*70)}:{execution:span(210+i*7),queue:span(i*2),conclusion:i===9?"failure":"success"})}]};
    });
    const jobs=attempts.slice(6).map((a,index)=>{
      const i=index+6,ago=i*12500,seconds=210+i*7,covered_ns=String((seconds-10)*1e9);
      return {source:a.source,repository_id:a.repository_id,workflow_id:a.workflow_id,run_id:a.run_id,
        attempt:a.attempt,job_id:a.jobs[0].id,runner_id:String(500+i),server:names[i%3],profile:["heavy","medium","small"][i%3],revision:"1",
        group_id:"33333333-3333-4333-8333-333333333333",
        timeline:{placement:date(ago+seconds+40),create_authorized:date(ago+seconds+35),created_observed:date(ago+seconds+22),
          start_authorized:date(ago+seconds+20),started_observed:date(ago+seconds+16),registration_observed:date(ago+seconds+42),
          assignment_observed:date(ago+seconds),process_retired:date(ago-7),released:date(ago-10)},
        observed_at:a.observed_at,completed_at:date(ago+1),started_at:date(ago+1+seconds),execution:span(seconds),conclusion:a.jobs[0].conclusion,
        allocated_millicpu:String([4000,2000,1000][i%3]),allocated_ram_mib:"4096",allocated_disk_mib:"20480",
        first_sample_at:date(ago+seconds),last_sample_at:date(ago+10),
        measured_runner_allocation:{samples:12,window_ns:span(seconds).nanoseconds,
          cpu:{covered_ns,complete:false,average_millicpu:String([2100,1750,440][i%3]),peak_interval_millicpu:"3000"},
          ram:{covered_ns,complete:false,mean_bytes:"524288000",sample_peak_bytes:"536870912",gauge_samples:12},
          disk:{state:"unavailable",reason:"disk_not_independently_measured"}}};
    });
    return {state:"observed",observed_at:date(0),coverage:"observed_subset",timing:{attempts},recorded_jobs:{expires_at:date(-100),jobs}};
  });
  await page.goto("/");
  await page.getByLabel("Admin read token").fill("a".repeat(64));
  const click=name=>page.getByRole("button",{name,exact:true}).click();
  await click("Connect read-only");
  await click("Load timing snapshot");
  await click("Load scaling summary");
  await click("Load repository catalog");
  await page.getByRole("checkbox",{name:"orchard/docs"}).check();
  await click("Check and add selected (1)");
  await expect(page.getByText("Onboarding checklist (1)")).toBeVisible();
  await expect(page.getByText(/GitHub jobs observed/)).toContainText("3 queued");
  const before=process.env.DAILY_BASELINE;
  if(!before){
    await click("Read server metrics");
    await expect(page.locator("#daily")).toContainText("93.5%",{timeout:30000});
    await expect(page.locator("#daily")).toContainText("35m 10s");
  }
  if(!before){
    const servers=page.locator("#daily-servers");
    await expect(servers).toContainText("Unattended operation is unverified");
    await expect(servers.getByRole("row").filter({hasText:"cedar"})).toContainText("Health unknown · Claims paused");
    const cedar=servers.locator("details").filter({hasText:"Inspect cedar"});
    await cedar.locator("summary").click();
    await expect(cedar).toContainText("Runner storage unknown");
    await expect(cedar).toContainText("Writer policy unknown");
    await expect(cedar).toContainText("Request a current policy observation");
    await expect(servers.getByRole("row").filter({hasText:"atlas"})).toContainText("Full host policy configured");
    await expect(cedar.getByRole("link",{name:"Inspect cedar"})).toHaveAttribute("href","#server-cedar");
    await cedar.locator("summary").click();
    const birch=servers.locator("details").filter({hasText:"Inspect birch"});
    await birch.locator("summary").focus();
    await page.keyboard.press("Enter");
    await expect(birch).toContainText("20000 of 1000000 inodes free");
    await expect(birch).toContainText("1 held");
    await expect(birch).toContainText(/Backend age at snapshot · (?:[0-9]+m )?[0-9]+s/);
    await expect(birch).toContainText("Host operator");
    await expect(birch).toContainText("Writer operator");
    await expect(birch).toContainText("obtain separate writer approval");
    await expect(servers.getByRole("row").filter({hasText:"birch"})).toContainText("Successor approval required");
    await expect(birch.getByRole("link",{name:"Check claims and retirement"})).toHaveAttribute("href","#lifecycle");
  }
  for(const width of [1440,1280,820,390]){
    await page.setViewportSize({width,height:width===390?844:width===1280?800:980});
    for(const id of before?["overview","commissioning"]:["overview","daily-servers","commissioning","analytics"]){
      await page.locator("#"+id).evaluate(el=>el.scrollIntoView());
      if(id==="daily-servers")expect(await page.locator("#daily-servers .table-wrap").evaluate(el=>el.scrollWidth<=el.clientWidth)).toBeTruthy();
      if(prefix)await page.screenshot({path:prefix+"-"+id+"-"+width+".png"});
    }
  }
  if(!before){
    await page.setViewportSize({width:720,height:600});
    const investigate=page.getByRole("button",{name:/Investigate oldest/});
    await investigate.focus();await page.keyboard.press("Enter");
    await expect(page.locator("#triage")).toContainText("Capacity operator");
    await page.getByText("Review proposed limits",{exact:true}).click();
    await page.getByText("Return to workflow review",{exact:true}).click();
    await page.getByText("Return to original overview",{exact:true}).click();
    await expect(investigate).toBeFocused();
    await page.getByText("Shift handoff and recovery changes").click();
    await page.getByLabel("Private site reference").fill("sample");
    await page.getByLabel("Maintenance scheduled").check();
    const download=page.waitForEvent("download");
    await click("Export private shift report");
    const file=await (await download).path();
    await page.getByLabel("Compare shift or disabled snapshot").setInputFiles(file);
    await expect(page.locator("#shift-report")).toContainText("Matching evidence");
    await page.getByText("Upgrade impact by changed component").click();
    await page.getByLabel("UI only",{exact:true}).check();
    await expect(page.locator("#shift-report")).toContainText("Retain physical results");
    await page.getByText("Check recorded decision",{exact:true}).click();
    await expect(page.locator("#wait-demo")).toHaveAttribute("open","");
    await page.getByLabel("Refresh interval").selectOption("120000");
    await click("Refresh fleet");
    await expect(page.locator("#daily")).toContainText("93.5%",{timeout:30000});
    await page.getByText("Job evidence and resource trends").click();
    await page.getByLabel("Compare observations by").selectOption("group_id");
    await expect(page.locator(".job-history")).toContainText("33333333-3333-4333-8333-333333333333");
    await expect(page.locator(".job-history .history-bars button")).toHaveCount(18);
    await page.locator(".job-history .history-bars button").first().click();
    await expect(page.getByText("Capacity released",{exact:true})).toBeVisible();
    await page.getByText("Replay mixed workloads").click();
    await page.getByRole("combobox",{name:"Original server"}).selectOption("atlas");
    await expect(page.getByText(/6 completed · 0 unserved/).first()).toBeVisible();
    await page.getByText("Local incident journal",{exact:true}).click();
    const now=Date.now();
    await page.getByLabel("Monitor report").setInputFiles({name:"report.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify({
      generated:now,site:"1".repeat(16),health:{evaluated:now,success:now},incidents:[{id:1,scope:"fleet",rule:"test",opened:now,seen:now,severity:"warning",action:"review",ack:null,mute:null}]}))});
    await expect(page.getByRole("heading",{name:"1 unresolved · 0 recovered in report"})).toBeVisible({timeout:20000});
    await page.getByText(/#1 fleet · test/).click();
    await expect(page.getByText("Export acknowledgement request")).toBeEnabled();
    await page.getByText("Estimate monthly host cost",{exact:true}).click();
    await page.getByLabel("Cost host").selectOption("atlas");
    await page.getByLabel("Monthly amount").fill("150");
    await page.getByLabel("Continuous slots").fill("4");
    await expect(page.getByText(/Unallocated or unobserved USD/)).toBeVisible();
    await page.getByText("Compare capacity investments").click();
    await page.getByLabel("Replay profile").selectOption("heavy");
    await expect(page.getByText("Second host",{exact:true})).toBeVisible();
    await page.getByText("Personal history views",{exact:true}).click();
    await page.getByLabel("View alias").fill("Daily");
    await click("Save or replace named view");
    await click("Open Daily");
    await expect(page.getByText("Applied to the current observation.")).toBeVisible();
    for(const r of repositories.slice(0,3))await page.getByRole("checkbox",{name:"orchard/"+r.name}).check();
    await click("Check and add selected (3)");
    await page.getByText("Save or resume onboarding",{exact:true}).click();
    await click("Save local checklist");
    await expect(page.getByText(/Saved this selection/)).toBeVisible();
    changed=true;
    await page.reload();
    await page.getByLabel("Admin read token").fill("a".repeat(64));
    await click("Connect read-only");
    await page.getByText("Save or resume onboarding",{exact:true}).click();
    await click("Resume saved checklist");
    await expect(page.getByText(/2 unchanged. 1 unavailable/)).toContainText("orchard/portal");
    await expect(page.getByRole("checkbox",{name:"orchard/portal"})).not.toBeChecked();
    await click("Discard saved checklist");
  }
  expect(errors).toEqual([]);
});

import {Find} from "./find.jsx";
import {WorkflowReview} from "./workflow-review.jsx";
import {Triage} from "./shift.jsx";
import {FairStatus} from "./fair-use.jsx";
import {ReplayHosts} from "./replay-context.jsx";
import {Continuity} from "./continuity.jsx";
import {Daily} from "./daily.jsx";
import { FleetAttention, FleetNavigation, FleetSummary, SetupGuide, useWarningPreferences } from "./operator-overview.jsx";
import {useOverviewMonitor} from "./overview-monitor.js";
import {Overhead} from "./overhead.jsx";
import {DemandObserverStatus} from "./demand-observer-status.jsx";
import {MixPrefillProvider} from "./mix-prefill-context.jsx";
import { PoolMappings } from "./broker-profiles.jsx";
import { AllocatorStatus } from "./allocator-status.jsx";
import { StockApplyControllerView } from "./stock-apply-view.jsx";
import {ForecastProvider} from "./forecast.jsx";
import {TraceContext} from "./trace-link.jsx";
import { Lifecycle } from "./lifecycle.jsx";
import { CapacityStates } from "./capacity-states.jsx";
import { createEntityInventoryReader } from "./entity-inventory-client.js";
import React, { useEffect, useRef, useState, useMemo, useCallback } from "react";
import { createRoot } from "react-dom/client";
import { ReadSession, SessionEnded } from "./client.js";
import "./style.css";
import {Commissioning} from "./commissioning.jsx";
import { ScalingLimitsSummary } from "./scaling-limits.jsx";
import { RepositorySelection } from "./repository-selection.jsx";
import { repositoryCatalogNavigationAvailable } from "./repository-catalog-client.js";
import { filterHosts } from "./host-filter.js";
import { poolPlacementSummary } from "./pool-placement.js";
import { AuditEvents } from "./audit-events.jsx";
import { Usage, dimensions, allocationText } from "./usage-bars.jsx";
import { validateProfilesList } from "./profiles-client.js";
import { validateUsageHistory } from "./usage-client.js";

import {panel} from "./deferred.jsx";
const ObservationReview=panel(()=>import("./observation-review.jsx"),"ObservationReview","Job archive",["observation-review", "selected-original", "original-decision", "route-model"],"review-observations");
const GarmManagement=panel(()=>import("./garm-management.jsx"),"GarmManagement","Repository management",["garm-management", "commissioned-pools", "repository-lifecycle"]);
const RepositoryCatalog=panel(()=>import("./repository-catalog.jsx"),"RepositoryCatalog","Repository catalog",["github-repository-catalog", "catalog-start", "github-repository-candidate"]);
const BrokerPolicy=panel(()=>import("./broker-policy.jsx"),"BrokerPolicy","Capacity policy and planning",["broker-policy"]);
const Servers=panel(()=>import("./servers.jsx"),"Servers","Server setup and history",["servers", "server-*", "management", "ssh-*", "native-*", "incus-*", "connection-management"]);
const Profiles=panel(()=>import("./profiles.jsx"),"Profiles","Runner profiles",["profiles", "profile-management"]);
const OnboardingPreflight=panel(()=>import("./onboarding.jsx"),"OnboardingPreflight","Onboarding",["onboarding-preflight"]);
const CIHealthPanel=panel(()=>import("./ci-health.jsx"),"CIHealthPanel","Jobs and analytics",["ci-health", "read-timing", "analytics", "ci-active-*", "ci-workflow-*", "ci-longest-*"],"load-job-timing");
const CISizingPanel=panel(()=>import("./ci-health-sizing.jsx"),"CISizingPanel","Runner sizing",["ci-health-sizing", "ci-sizing-*"]);
const Timeline=panel(()=>import("./timeline.jsx"),"Timeline","Operation timeline",["timeline"]);
const Outstanding=panel(()=>import("./outstanding.jsx"),"Outstanding","Outstanding allocations",["outstanding"]);
const Workers=panel(()=>import("./workers.jsx"),"Workers","Background jobs",["workers"]);
const Backups=panel(()=>import("./backups.jsx"),"Backups","Backup and recovery",["backups"]);
const Readiness=panel(()=>import("./readiness.jsx"),"Readiness","Readiness centre",["readiness"]);
const DatabaseHealth=panel(()=>import("./database-health.jsx"),"DatabaseHealth","Database health",["database-health"]);
const HostForecasts=panel(()=>import("./host-forecasts.jsx"),"HostForecasts","Host forecasts",["host-forecasts"]);
const Playback=panel(()=>import("./playback.jsx"),"Playback","Fleet playback",["playback","playback/*"]);
const Capabilities=panel(()=>import("./capabilities.jsx"),"Capabilities","Feature availability",["capabilities"]);
const Reporting=panel(()=>import("./reporting.jsx"),"Reporting","Report history",["reports"]);
const CertificateHealth=panel(()=>import("./certificate-health.jsx"),"CertificateHealth","Certificate health",["trust"]);

const fmt = (n) => n.toLocaleString();
const date = (value) => new Date(value).toLocaleString();
function Brand() {
  return (
    <div className="brand">
      gc
      <span>
        Garm capacity
        <br />
        controller
      </span>
    </div>
  );
}
function BackendBinding({ status }) {
  if (status === "legacy_scope_import_required") return <p className="error">Legacy charged host scope requires a separate qualified import workflow. This console cannot clear, reset or auto-bind it, even after later cancellation.</p>;
  if (status === "bound_observation") return <p className="muted">Backend binding: authenticated daemon observation only. Not physical-hardware, whole-host capacity or parent-quota qualification.</p>;
  return <p className="drain-warning">Backend unbound. Enabling host mode does not establish a binding or qualify capacity.</p>;
}
function Notice() {
  return (
    <div className="notice">
      <strong>Experimental · Not production qualified</strong>
      <span>
        Capacity totals show reserved resources. Check server observations for measured usage.
        Existing idle runners can receive jobs after you pause placement.
      </span>
    </div>
  );
}

export function Dashboard({ data, busy, refresh, poll, disconnect, readGarm, readFleetScopes, readRepositoryPreactivation, readDisabledPoolStage, readRepositoryLifecycle, readScalingSummary, readRepositoryCatalog, readOnboarding, readHostLifecycle, readEntityInventory, readProfiles, readMix, readUsage, readFleetHistory, readBrokerPolicy, readReport, readCapacityStates, readPoolMappings, readAllocatorStatus, readDemandObserverStatus, readAllocatorPlan, readOverheadRefresh, readNativeEnrollment, readRetirementStatus, ciHealthAvailable, readCIHealth, ciHealthSizingAvailable, readCISizing }) {
  const entityReaders = useMemo(() => typeof readEntityInventory === "function" ? createEntityInventoryReader(readEntityInventory) : {}, [readEntityInventory]);
  const [settings, setSettings] = useWarningPreferences();
  const [trace,setTrace]=useState(null);
  const [handoff, setHandoff]=useState(null);
  const [activity, setActivity] = useState(null);
  const [scopeObservation,setScopeObservation] = useState(null);
  const summaryReader = useRef(null);
  const [summaryStatus, setSummaryStatus] = useState(null);
  const [groupObservation, setGroupObservation] = useState(null);
  const [hostFilter, setHostFilter] = useState("all");
  const [period,setPeriod]=useState(60000);
  const [include,setInclude]=useState(false);
  const allPending=useRef(false),previousData=useRef(data);
  const [cycle,setCycle]=useState(0);
  const monitor = useOverviewMonitor(data, busy, poll,period);
  useEffect(()=>{
    if(previousData.current===data)return;
    previousData.current=data;
    if(!monitor.interrupted&&(allPending.current||monitor.enabled&&include)){
      setCycle(n=>n+1);
      summaryReader.current?.load();
    }
    allPending.current=false;
  },[data,monitor.enabled,monitor.interrupted,include]);
  const visibleHosts = filterHosts(monitor.hosts, hostFilter);
  // The authenticated overview must explicitly advertise an attached source;
  // do not probe the optional route when the marker is absent.
  const showCIHealth = ciHealthAvailable===true && typeof readCIHealth==="function";
  const showCISizing = ciHealthSizingAvailable===true && typeof readCISizing==="function";
  const showRepositoryCatalog = repositoryCatalogNavigationAvailable(data.repository_catalog_available, readRepositoryCatalog);
  const currentActivity=!monitor.interrupted && activity?.read===readCIHealth ? activity : null;
  const currentScaling=!monitor.interrupted && groupObservation?.overview===data && groupObservation.summary?.policy_revision===data.policy_revision ? groupObservation.summary : null;
  return (
    <MixPrefillProvider>
      <RepositorySelection enabled={showRepositoryCatalog}>
      <aside className="sidebar">
        <Brand />
        <FleetNavigation fleet={Boolean(data.fleet_console)} observations={Boolean(data.observations_available)} incidents={Boolean(data.incidents)} catalog={showRepositoryCatalog} history={showCIHealth} sizing={showCISizing} managesRepos={data.garm_management_available || data.stock_repository_handoff_id || data.stock_repository_handoff_ids?.length || data.fleet_console || data.fleet_policy_generation} />
        <div className="sidebar-bottom">
          <span className="pill amber">Experimental ledger</span>
          <p>
            Policy edits require a separate management credential.
          </p>
        </div>
      </aside>
      <WorkflowReview revision={data.policy_revision}>
      <ForecastProvider read={readReport} observed={currentActivity?.observed_at} revision={data.policy_revision}>
      <TraceContext.Provider value={readReport ? (query,origin)=>setTrace({query,origin}) : null}>
      <main id="overview">
        <div className="topline">
          <span>
            Fleet <b>/</b> Capacity and activity
          </span>
          {readReport&&data.fleet_console&&!monitor.interrupted&&<Find key={data.fleet_policy_generation} read={readReport}/>}
          <button className="quiet" onClick={disconnect}>
            Disconnect
          </button>
        </div>
        <header>
          <div>
            <div className="eyebrow">CAPACITY MANAGEMENT</div>
            <h1>Allocation overview</h1>
            <p className="subtitle">
              Reservations across servers and pools.
            </p>
          </div>
          <button className="quiet" disabled={busy} onClick={refresh}>
            {busy ? "Refreshing…" : "Refresh snapshot"}
          </button>
        </header>
        <div className="daily-tools">
          <strong>Experimental · Not production qualified</strong>
          <button className="quiet" disabled={busy||monitor.interrupted} onClick={()=>{allPending.current=true;refresh();}}>Refresh fleet</button>
          {showCIHealth&&<button className="quiet" onClick={()=>window.dispatchEvent(new Event("load-job-timing"))}>Read jobs</button>}
          {readScalingSummary&&<button className="quiet" onClick={()=>summaryReader.current?.load()}>Read capacity</button>}
          <a href="#commissioning">Commissioning →</a>
        </div>
        <Triage interrupted={monitor.interrupted} data={data} hosts={monitor.hosts} activity={currentActivity} summary={currentScaling}/>
        <Daily scopes={!monitor.interrupted&&scopeObservation?.overview===data?scopeObservation.view:null} onHandoff={setHandoff} readRepositoryLifecycle={readRepositoryLifecycle} readHostLifecycle={readHostLifecycle} refresh={refresh} cycle={cycle} hosts={monitor.hosts} data={data} activity={currentActivity} history={showCIHealth} settings={settings}
          read={readFleetHistory} scaling={currentScaling} interrupted={monitor.interrupted}/>
        <div className="overview-monitor">
          <label><input type="checkbox" checked={monitor.enabled} onChange={e => monitor.toggle(e.target.checked)} /> {period===60000?"Refresh overview every minute":"Automatic overview refresh"}</label>
          <label>Refresh interval <select value={period} onChange={e=>setPeriod(Number(e.target.value))}>
            <option value={60000}>1 minute</option><option value={120000}>2 minutes</option><option value={300000}>5 minutes</option>
          </select></label>
          <label><input type="checkbox" checked={include} onChange={e=>setInclude(e.target.checked)}/> Include job, capacity and server reads on automatic refresh</label>
          <span>Snapshot <time dateTime={data.observed_at}>{date(data.observed_at)}</time> · {monitor.age ? monitor.age + " min old" : "less than a minute old"}</span>
          <p className="muted">Refresh fleet reads the overview, jobs, capacity and server metrics. Automatic updates pause in hidden tabs.
            Job refresh resets temporary analysis. Save filters before enabling it. Expired readings stay unavailable between updates.</p>
          {monitor.interrupted && <p className="drain-warning" role="status">{monitor.paused || "Monitoring interrupted"}. Showing recorded values only.
            {monitor.enabled ? " A new read is due when online and visible." : " Refresh the snapshot to check current status."}</p>}
        </div>
        <p className="muted">Reserved resources · Existing idle runners can receive jobs after placement pauses.</p>
        <div className="metrics">
          <Usage allocation={data.global} metric />
        </div>
        <FleetSummary data={data} historyAvailable={showCIHealth} activity={!monitor.interrupted && activity?.read === readCIHealth ? activity : null} />
        <Commissioning status={summaryStatus} requestSummary={() => summaryReader.current?.load()} scopes={!monitor.interrupted && scopeObservation?.overview===data ? scopeObservation.view : null}
          writer={data.fleet_console && typeof readFleetScopes==="function"} data={data} hosts={monitor.hosts} catalog={showRepositoryCatalog} interrupted={monitor.interrupted}
          canRead={typeof readScalingSummary === "function"} scaling={!monitor.interrupted && groupObservation?.overview === data ? groupObservation.summary : null} />
        <Continuity activity={currentActivity} interrupted={monitor.interrupted} handoff={handoff} readSummary={readScalingSummary} data={data} hosts={monitor.hosts} summary={currentScaling} scopes={!monitor.interrupted && scopeObservation?.overview===data ? scopeObservation.view : null}/>
        <SetupGuide data={data} />
        <FleetAttention hosts={monitor.hosts} groupReaderAvailable={typeof readScalingSummary === "function"} data={data} settings={settings} setSettings={setSettings} scaling={!monitor.interrupted && groupObservation?.overview === data ? groupObservation.summary : null} />
        {data.guarded_inventory_hold && <div className="notice" role="status"><strong>Admission paused for inventory</strong><span>{({
          guarded_inventory_source_missing: "The writer is missing an authenticated inventory reader for the complete fleet.",
          guarded_inventory_stock_incomplete: "The writer could not read the complete managed GARM inventory.",
          guarded_inventory_physical_incomplete: "At least one host could not provide a complete physical inventory.",
          guarded_inventory_identity_mismatch: "Inventory did not match the commissioned hosts, repositories and original allocations.",
        })[data.guarded_inventory_hold]}</span></div>}
        {data.legacy_source_preparations > 0 && <div className="notice" role="status"><strong>Original source preparation history unavailable</strong><span>{data.legacy_source_preparations} historical reservations remain charged but cannot be retroactively qualified for creation. Reconciliation, current runner metadata and this console cannot reset or import their original JIT history.</span></div>}
        {data.legacy_unplanned_reservations > 0 && <div className="notice" role="status"><strong>Historical execution plans unavailable</strong><span>{data.legacy_unplanned_reservations} reservations remain charged but lack immutable execution plans. They cannot be created or automatically imported. This console cannot reset or clear their history.</span></div>}
        {data.hosts.some((host) => host.backend_binding_status === "legacy_scope_import_required") && <div className="notice" role="status"><strong>Legacy backend scope import required</strong><span>Previously charged hosts cannot auto-bind, including after later cancellation removes charges. A separate qualified scope-import workflow is required and is not implemented. Mode and budget edits do not clear this exclusion.</span></div>}
        <div className="snapshot-meta" role="status">
          <span>
            Snapshot {date(data.observed_at)} · Epoch {fmt(data.epoch)}
          </span>
          <span>
            Provisioning{" "}
            {data.experimental_provisioning_enabled
              ? "enabled (experimental)"
              : "off"}{" "}
            · Admission barrier {data.admission_ready ? "ready" : "not ready"}
          </span>
        </div>
        {!data.fleet_console && <AllocatorStatus read={readAllocatorStatus} />}
        {data.observations_available && <ObservationReview read={readFleetHistory}/>}
        <div id="jobs">{!showCIHealth && <section className="card commissioning"><h2 id="analytics">Jobs and analytics</h2>
          <p>Workflow history unavailable. Ask the administrator to configure an approved timing source. <a href="#servers">Inspect server readings</a> separately.</p></section>}
        {showCIHealth && <ReplayHosts.Provider value={monitor.hosts}><CIHealthPanel activate={cycle>0} cycle={cycle} enabled={ciHealthAvailable} read={readCIHealth} onActivity={setActivity} /></ReplayHosts.Provider>}
        </div>
        {showCISizing && <CISizingPanel enabled={ciHealthSizingAvailable} read={readCISizing} />}
        {readReport && data.fleet_console && <Workers read={readReport} scope={JSON.stringify([data.fleet_policy_generation,data.policy_revision,data.epoch])}/>}
        {readReport && data.fleet_console && <Backups read={readReport} scope={JSON.stringify([data.fleet_policy_generation,data.policy_revision,data.epoch])}/>}
        {readReport && data.fleet_console && <Readiness read={readReport} scope={JSON.stringify([data.fleet_policy_generation,data.policy_revision,data.epoch])}/>}
        {readReport && data.fleet_console && <DatabaseHealth read={readReport} scope={JSON.stringify([data.fleet_policy_generation,data.policy_revision,data.epoch])}/>}
        {readReport && data.fleet_console && <HostForecasts read={readReport} scope={JSON.stringify([data.fleet_policy_generation,data.policy_revision,data.epoch])}/>}
        {readReport && data.fleet_console && <Playback read={readReport} scope={data.fleet_policy_generation}/>}
        {readReport && data.fleet_console && <Capabilities read={readReport} scope={JSON.stringify([data.fleet_policy_generation,data.policy_revision,data.epoch])}/>}
        {readReport && <Reporting read={readReport}/>}
        {readReport && <CertificateHealth read={readReport}/>}
        {readReport && <Outstanding read={readReport} hosts={data.hosts}/>}
        {readReport && <Timeline activate={!!trace} read={readReport} selection={trace}/>}
        <Lifecycle data={{...data, hosts:monitor.hosts}} readRetirementStatus={data.fleet_console ? undefined : readRetirementStatus} />
        {(data.garm_management_available || data.stock_repository_handoff_id || data.stock_repository_handoff_ids?.length || data.fleet_console || data.fleet_policy_generation) && <GarmManagement onReadback={view => setScopeObservation({overview:data,view})} refresh={refresh} readFleetScopes={readFleetScopes} fleetConsole={data.fleet_console} fleetGeneration={data.fleet_policy_generation} readBrokerPolicy={readBrokerPolicy} readPoolMappings={readPoolMappings} readProfiles={readProfiles} read={readGarm} readRepositoryPreactivation={readRepositoryPreactivation} readDisabledPoolStage={readDisabledPoolStage} readRepositoryLifecycle={readRepositoryLifecycle} stockRepositoryID={data.stock_repository_handoff_id} stockRepositoryIDs={data.stock_repository_handoff_ids} {...entityReaders} />}
        {typeof readScalingSummary === "function" && <ScalingLimitsSummary reader={summaryReader} onStatus={setSummaryStatus} overview={data} follow={monitor.enabled && !monitor.interrupted} read={readScalingSummary} onObservation={summary => setGroupObservation({ overview: data, summary })} />}
        {showRepositoryCatalog && <RepositoryCatalog read={readRepositoryCatalog} scenario={{data,scaling:currentScaling,activity:currentActivity,scopes:!monitor.interrupted && scopeObservation?.overview===data ? scopeObservation.view : null}} />}
        {data.onboarding_preflight_available && <OnboardingPreflight read={readOnboarding} />}
        <Overhead value={data.non_pool_overhead} />
        <section id="hosts">
          <div className="section-heading">
            <h2>
              Hosts <small>{data.hosts.length}</small>
            </h2>
            <span className="muted">
              Health is the last recorded observation.
            </span>
          </div>
          <div className="host-filter">
            <label htmlFor="host-attention">Show hosts</label>
            <select id="host-attention" value={hostFilter} onChange={(event) => setHostFilter(event.target.value)}>
              <option value="all">All hosts</option>
              <option value="paused">New claims paused</option>
              <option value="stale">Stale or unavailable observation</option>
              <option value="unhealthy">Last observed unhealthy</option>
            </select>
            <button className="quiet" disabled={hostFilter === "all"} onClick={() => setHostFilter("all")}>Show all hosts</button>
          </div>
          <p className="muted" role="status">Showing {visibleHosts.length} of {data.hosts.length} hosts in this snapshot. Filters do not change budgets or pool placement.</p>
          {data.hosts.length === 0 ? (
            <p className="empty">No hosts configured in this ledger.</p>
          ) : visibleHosts.length === 0 ? (
            <p className="empty">No hosts match this filter.</p>
          ) : (
            <div className="hosts">
              {visibleHosts.map((h) => (
                <article className="card host" key={h.id}>
                  <div className="host-heading">
                    <div className="host-icon" aria-hidden="true">
                      ▤
                    </div>
                    <div>
                      <h3>{h.id}</h3>
                      <span className="muted">Configured mode: {h.mode}</span>
                    </div>
                    <span
                      className={`pill ${h.new_claims_paused || !h.observation_fresh ? "amber" : "green"}`}
                    >
                      {h.new_claims_paused
                        ? "New claims paused"
                        : "New claims allowed at snapshot"}
                    </span>
                  </div>
                  <BackendBinding status={h.backend_binding_status} />
                  <FairStatus host={h} />
                  <Usage allocation={h} />
                  <div className="host-footer">
                    <span>
                      {h.backend_binding_status !== "bound_observation" ? "Connection unverified" :
                        !h.observation_fresh ? "Health unknown · stale / unavailable" :
                        (h.last_observed_healthy ? "Healthy" : "Unhealthy") + (h.observation_valid_until ? " · fresh observation" : " at snapshot")}
                    </span>
                    {Date.parse(h.observed_at) > 0 ? <time dateTime={h.observed_at}>{date(h.observed_at)}</time> : "No observation recorded"}
                  </div>
                  {h.new_claims_paused && (
                    <p className="drain-warning">
                      Not drained. Existing idle runners may still receive jobs.
                    </p>
                  )}
                </article>
              ))}
            </div>
          )}
        </section>
        <section id="pools">
          <div className="section-heading">
            <h2>
              Repository pools <small>{data.pools.length}</small>
            </h2>
            <span className="muted">
              Declared allocations / configured budgets
            </span>
          </div>
          <div className="card table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Pool</th>
                  <th>Placement hosts</th>
                  <th>CPU · millicores</th>
                  <th>Memory · MiB</th>
                  <th>Runners</th>
                  <th>Disk · MiB</th>
                </tr>
              </thead>
              <tbody>
                {data.pools.map((p) => (
                  <tr key={p.id}>
                    <td>
                      <strong>{p.id}</strong>
                    </td>
                    <td>{p.hosts?.join(", ") || "None"}<p className="muted">{poolPlacementSummary(p, data.hosts)}</p></td>
                    {dimensions.map(([k]) => (
                      <td key={k}>
                        {allocationText(p,k)}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
            {data.pools.length === 0 && (
              <p className="empty">No pools configured in this ledger.</p>
            )}
            <p className="table-note">
              Placement diagnostics use this recorded snapshot only, not live health, available budget, pool admission or a permission to provision.
              Priority, labels and idle-target controls are not exposed by this
              read-only API.
            </p>
          </div>
          <PoolMappings fleetGeneration={data.fleet_policy_generation} readMappings={readPoolMappings} readProfiles={readProfiles} />
        </section>
        <Servers activate={!!handoff || cycle>0} scaling={currentScaling} scopes={!monitor.interrupted&&scopeObservation?.overview===data?scopeObservation.view:null} displayHosts={monitor.hosts} data={data} readOnboarding={readOnboarding} readUsage={readUsage} readFleetHistory={readFleetHistory} readHostLifecycle={readHostLifecycle} refresh={refresh} readOverheadRefresh={readOverheadRefresh} readNativeEnrollment={readNativeEnrollment} />
        <Profiles fleetGeneration={data.fleet_policy_generation} managementEnabled={data.management_enabled === true} readProfiles={readProfiles} readMix={readMix} hosts={data.hosts} />
        {!data.fleet_console && <DemandObserverStatus read={readDemandObserverStatus} />}
        <BrokerPolicy readCatalog={showRepositoryCatalog?readRepositoryCatalog:undefined} scenario={{data,hosts:monitor.hosts,scaling:currentScaling,activity:currentActivity}} fleetConsole={data.fleet_console} verifiedNativeLinks={Boolean(data.stock_repository_handoff_ids?.length)} readGarm={data.garm_management_available ? readGarm : undefined} fleetGeneration={data.fleet_policy_generation} readPolicy={readBrokerPolicy} readPlan={data.fleet_console ? undefined : readAllocatorPlan} />
        <StockApplyControllerView />
        <div className="bottom-grid">
          <CapacityStates read={readCapacityStates} />
          <AuditEvents events={data.events} />
        </div>
        <footer>
          Inspect the original receipt in lifecycle and audit history when a change has an uncertain outcome.
        </footer>
      </main>
      </TraceContext.Provider>
      </ForecastProvider>
      </WorkflowReview>
      </RepositorySelection>
    </MixPrefillProvider>
  );
}
export function App() {
  const session = useRef(new ReadSession());
  const generation = useRef(0);
  const input = useRef(null);
  const [historyRevision, setHistoryRevision] = useState(0);
  const [data, setData] = useState(null),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const disconnect = useCallback(() => {
    generation.current++;
    session.current.disconnect();
    if (input.current) input.current.value = "";
    setData(null);
    setBusy(false);
    setError("");
  }, []);
  const readEntityInventory = useCallback(async (options) => {
    try { return await session.current.entityInventorySnapshot(options); }
    catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
  }, [disconnect]);
  const readDemandObserverStatus=useCallback(async(options)=>{try{return await session.current.demandObserverStatusSnapshot(options);}catch(error){if(error instanceof SessionEnded&&error.message){disconnect();setError(error.message);}throw error;}},[disconnect]);
  const readAllocatorStatus=useCallback(async(options)=>{try{return await session.current.allocatorStatusSnapshot(options);}catch(error){if(error instanceof SessionEnded&&error.message){disconnect();setError(error.message);}throw error;}},[disconnect]);
  const readRetirementStatus=useCallback(async(options)=>{try{return await session.current.nativeRetirementStatusSnapshot(options);}catch(error){if(error instanceof SessionEnded&&error.message){disconnect();setError(error.message);}throw error;}},[disconnect]);
  const readScope=JSON.stringify([data?.policy_revision,data?.epoch,data?.fleet_policy_generation,data?.observations_available,data?.ci_health_available,data?.ci_health_sizing_available]);
  const readCIHealth = useCallback(async (options) => {
    try {
      return options?.jobLink
        ? await session.current.ciHealthJobDestination(options.jobLink, options)
        : options?.runLink
          ? await session.current.ciHealthRunDestination(options.runLink, options)
          : await session.current.ciHealthSnapshot(options);
    }
    catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
  }, [disconnect,readScope]);
  const readCISizing = useCallback(async (options) => {
    try {
      return await session.current.ciHealthSizingSnapshot(options);
    }
    catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
  }, [disconnect,readScope]);
  // Refresh measured history once per manual read, avoiding automatic fan-out on busy
  // transitions. Stable identity also prevents unrelated renders aborting reads.
  const readUsage = useCallback(async (host, options) => {
    try { return await session.current.usageHistory(host, options); }
    catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
  }, [disconnect, historyRevision,readScope]);
  const readFleetHistory = useCallback(async (host, options) => {
    try {
      if (options?.archive) return await session.current.observations(options.archive,options);
      return await session.current.fleetHistory(host, options);
    }
    catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
  }, [disconnect, historyRevision,readScope]);
  useEffect(() => {
    window.addEventListener("pagehide", disconnect);
    return () => {
      window.removeEventListener("pagehide", disconnect);
      session.current.disconnect();
    };
  }, []);
  const overviewFlight=useRef(null);
  const load = useCallback(async (token = undefined, signal = undefined) => {
    if(token===undefined && overviewFlight.current && (!overviewFlight.current.signal || signal && !overviewFlight.current.signal.aborted))return overviewFlight.current.done;
    let finish;
    const flight={signal,done:new Promise(resolve=>{finish=resolve;})};
    overviewFlight.current=flight;
    const request = ++generation.current;
    setBusy(true);
    setError("");
    try {
      const next = await (token === undefined
        ? session.current.refresh(signal)
        : session.current.connect(token));
      if (request === generation.current && !signal?.aborted) {
        if (!signal) setHistoryRevision(n => n + 1);
        setData(next);
      }
    } catch (err) {
      if (request === generation.current && !(err instanceof SessionEnded)) {
        setData(null);
        setError(err.message);
      }
    } finally {
      finish();
      if(overviewFlight.current===flight)overviewFlight.current=null;
      if (request === generation.current) setBusy(false);
    }
  }, []);
  const poll = useCallback(signal => load(undefined, signal), [load]);
  if (data?.mode === "ci-health-only") {
    return (
      <>
        <aside className="sidebar"><Brand /><a className="nav" href="#ci-health">CI Health</a></aside>
        <main>
          <div className="topline"><span>Workflow resource history</span><button className="quiet" onClick={disconnect}>Disconnect</button></div>
          <CIHealthPanel activate enabled={true} read={readCIHealth} />
        </main>
      </>
    );
  }
  if (data)
    return (
      <Dashboard
        data={data}
        readAllocatorStatus={readAllocatorStatus}
        readDemandObserverStatus={readDemandObserverStatus}
        readRetirementStatus={readRetirementStatus}
        ciHealthAvailable={data.ci_health_available === true}
        readCIHealth={readCIHealth}
        ciHealthSizingAvailable={data.ci_health_sizing_available === true}
        readCISizing={readCISizing}
        busy={busy}
        refresh={() => load()}
        poll={poll}
        disconnect={disconnect}
        readOnboarding={async () => {
          try { return await session.current.onboardingSnapshot(); }
          catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
        }}
        readEntityInventory={readEntityInventory}
        readReport={async (route,params,options) => {
          try { return await session.current.report(route,params,options); }
          catch(error) { if(error instanceof SessionEnded && error.message) {disconnect();setError(error.message);} throw error; }
        }}
        readCapacityStates={async () => {
          try { return await session.current.capacityStatesSnapshot(); }
          catch(error) { if(error instanceof SessionEnded && error.message) {disconnect();setError(error.message);} throw error; }
        }}
        readPoolMappings={async () => {
          try { return await session.current.poolMappingsSnapshot(); }
          catch(error) { if(error instanceof SessionEnded && error.message) {disconnect();setError(error.message);} throw error; }
        }}
        readNativeEnrollment={async options=>{try{return await session.current.nativeEnrollmentSnapshot(options);}catch(error){if(error instanceof SessionEnded&&error.message){disconnect();setError(error.message);}throw error;}}}
        readOverheadRefresh={async options=>{try{return await session.current.overheadRefreshSnapshot(options);}catch(error){if(error instanceof SessionEnded&&error.message){disconnect();setError(error.message);}throw error;}}}
        readAllocatorPlan={async (options) => {
 try{return await session.current.allocatorPlanSnapshot(options);}catch(error){if(error instanceof SessionEnded&&error.message){disconnect();setError(error.message);}throw error;}
 }}
        readFleetScopes={async options => {
          try { return await session.current.fleetScopes(options); }
          catch(error) { if(error instanceof SessionEnded && error.message){ disconnect(); setError(error.message); } throw error; }
        }}
        readBrokerPolicy={async () => {
          try { return await session.current.brokerPolicySnapshot(); }
          catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
        }}
        readMix={async (host) => {
          try { return await session.current.runnerMixSnapshot(host); }
          catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
        }}
        readProfiles={async () => {
          try { return await session.current.profilesSnapshot(); }
          catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
        }}
        readUsage={readUsage}
        readFleetHistory={readFleetHistory}
        readRepositoryCatalog={async (options) => {
          try { return await session.current.repositoryCatalogSnapshot(options); }
          catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
        }}
        readRepositoryPreactivation={async (options) => {
          try { return await session.current.repositoryPreactivationSnapshot(options); }
          catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
        }}
        readDisabledPoolStage={async (options) => {
          try { return await session.current.disabledPoolStageSnapshot(options); }
          catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
        }}
        readHostLifecycle={async (hostID, options) => {
          try { return await session.current.hostLifecycle(hostID, options); }
          catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
        }}
        readRepositoryLifecycle={async (repositoryID, options) => {
          try { return await session.current.repositoryLifecycle(repositoryID, options); }
          catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
        }}
        readScalingSummary={async (options) => {
          try { return await session.current.scalingSummary(options); }
          catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
        }}
        readGarm={async () => {
          try { return await session.current.garmSnapshot(); }
          catch (error) { if (error instanceof SessionEnded && error.message) { disconnect(); setError(error.message); } throw error; }
        }}
      />
    );
  return (
    <div className="login">
      <div className="card login-card">
        <Brand />
        <div className="eyebrow login-eyebrow">READ-ONLY MANAGEMENT</div>
        <h1>Connect to your ledger</h1>
        <a href="/#operator" onClick={()=>setTimeout(()=>window.location.reload(),0)}>Check certificate access and available controls</a>
        <p className="subtitle">
          Use the read token issued by your local admin service. No provider or
          Incus credentials belong here.
        </p>
        <Notice />
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const token = input.current.value;
            input.current.value = "";
            void load(token);
          }}
        >
          <label htmlFor="token">Admin read token</label>
          <input
            ref={input}
            id="token"
            name="read-token"
            type="password"
            autoComplete="off"
            spellCheck={false}
            disabled={busy}
            required
            aria-describedby="token-note"
          />
          <p className="muted" id="token-note">
            64 lowercase hexadecimal characters. Kept only in memory until
            disconnect, error or page exit. Reloading requires reconnection.
          </p>
          <button className="primary" disabled={busy} type="submit">
            {busy ? "Connecting…" : "Connect read-only"}
          </button>
          <button className="quiet" type="button" onClick={disconnect}>
            Cancel / clear
          </button>
        </form>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <p className="muted">
          This client reads only the same-origin admin API. There is no
          demo-data fallback.
        </p>
      </div>
    </div>
  );
}
if (typeof document !== "undefined") {
  const root=createRoot(document.getElementById("root"));
  if(window.location.hash==="#diagnostics"){
    const Diagnostics=React.lazy(()=>import("./diagnostics.jsx"));
    root.render(<React.Suspense fallback="Opening diagnostics…"><Diagnostics/></React.Suspense>);
  }else if(window.location.hash==="#delivery-control"){
    const Delivery=React.lazy(()=>import("./delivery.jsx"));
    root.render(<React.Suspense fallback="Opening outbox…"><Delivery/></React.Suspense>);
  }else if(window.location.hash==="#recommendations"){
    const Manage=React.lazy(()=>import("./recommendations.jsx"));
    root.render(<React.Suspense fallback="Opening recommendations…"><Manage/></React.Suspense>);
  }else if(window.location.hash==="#prediction"){
    const Manage=React.lazy(()=>import("./prediction.jsx"));
    root.render(<React.Suspense fallback="Opening preparation forecast…"><Manage/></React.Suspense>);
  }else if(window.location.hash==="#sharing"){
    const Manage=React.lazy(()=>import("./sharing.jsx"));
    root.render(<React.Suspense fallback="Opening repository sharing…"><Manage/></React.Suspense>);
  }else if(window.location.hash==="#policy-trial"){
    const Manage=React.lazy(()=>import("./policy-trial.jsx"));
    root.render(<React.Suspense fallback="Opening policy trial…"><Manage/></React.Suspense>);
  }else if(window.location.hash.split("?")[0]==="#workflow-detail"){
    const Manage=React.lazy(()=>import("./workflow-detail.jsx"));
    root.render(<React.Suspense fallback="Opening workflow performance…"><Manage/></React.Suspense>);
  }else if(window.location.hash==="#budget-settings"){
    const Manage=React.lazy(()=>import("./budget-settings.jsx"));
    root.render(<React.Suspense fallback="Opening budget review…"><Manage/></React.Suspense>);
  }else if(window.location.hash==="#chargeback"){
    const Manage=React.lazy(()=>import("./chargeback.jsx"));
    root.render(<React.Suspense fallback="Opening monthly charges…"><Manage/></React.Suspense>);
  }else if(window.location.hash==="#summaries"){
    const Manage=React.lazy(()=>import("./summaries.jsx"));
    root.render(<React.Suspense fallback="Opening scheduled summaries…"><Manage/></React.Suspense>);
  }else if(window.location.hash==="#retention"){
    const Manage=React.lazy(()=>import("./retention.jsx"));
    root.render(<React.Suspense fallback="Opening retention review…"><Manage/></React.Suspense>);
  }else if(window.location.hash==="#worker-control"){
    const Manage=React.lazy(()=>import("./workers.jsx"));
    root.render(<React.Suspense fallback="Opening workers…"><Manage/></React.Suspense>);
  }else if(window.location.hash==="#operator"){
    const Discovery=React.lazy(()=>import("./capabilities.jsx"));
    root.render(<React.Suspense fallback="Opening discovery…"><Discovery/></React.Suspense>);
  }else if(window.location.hash==="#sizing"){
    const Sizing=React.lazy(()=>import("./sizing.jsx"));
    root.render(<React.Suspense fallback="Opening profile trials…"><Sizing/></React.Suspense>);
  }else if(window.location.hash==="#maintenance"){
    const Maintenance=React.lazy(()=>import("./maintenance.jsx"));
    root.render(<React.Suspense fallback="Opening maintenance…"><Maintenance/></React.Suspense>);
  }else if(window.location.hash==="#recovery"){
    const Recovery=React.lazy(()=>import("./recovery.jsx"));
    root.render(<React.Suspense fallback="Opening recovery…"><Recovery/></React.Suspense>);
  }else if(window.location.hash==="#fleet-document"){
    const Policy=React.lazy(()=>import("./fleet-document.jsx"));
    root.render(<React.Suspense fallback="Opening policy…"><Policy/></React.Suspense>);
  }else if(window.location.hash==="#team"){
    const Team=React.lazy(()=>import("./team.jsx"));
    root.render(<React.Suspense fallback="Opening team access…"><Team/></React.Suspense>);
  }else root.render(<App />);
}

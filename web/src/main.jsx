import { startOperatorSession } from "./operator-session.js";
import React, { useEffect, useRef, useState, useCallback } from "react";
import { createRoot } from "react-dom/client";
import { ReadSession, SessionEnded } from "./client.js";
import "./style.css";
import {Brand,CIHealthPanel} from "./shell.jsx";

class RouteError extends React.Component{
 state={failed:false};
 static getDerivedStateFromError(){return {failed:true}}
 render(){
  if(!this.state.failed)return this.props.children;
  return <main className="card"><p role="alert">This view could not open. Check connectivity. Reloading clears local drafts and requires signing in again.</p>
   <button onClick={()=>window.location.reload()}>Reload console</button>
   {this.props.cancel&&<button onClick={this.props.cancel}>Disconnect</button>}
  </main>
 }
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

export function App() {
  const session=useRef(null);
  if(!session.current)session.current=new ReadSession();
  const [Dashboard,replace]=useState(null);
  const generation = useRef(0);
  const input = useRef(null);
  const [historyRevision, setHistoryRevision] = useState(0);
  const [data, setData] = useState(null),
    [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const disconnect = useCallback(() => {
    generation.current++;
    session.current.disconnect();
    replace(null);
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
  const readReport=useCallback(async(route,params,options)=>{
    try{return await session.current.report(route,params,options)}
    catch(error){if(error instanceof SessionEnded && error.message){disconnect();setError(error.message)}throw error}
  },[disconnect,readScope]);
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
    let finish=()=>{};
    const flight={signal,done:new Promise(resolve=>{finish=()=>resolve(undefined);})};
    overviewFlight.current=flight;
    const request = ++generation.current;
    setBusy(true);
    setError("");
    try {
      const next = await (token === undefined
        ? session.current.refresh(signal)
        : session.current.connect(token));
      if(token!==undefined&&next.mode!=="ci-health-only"&&request===generation.current){
        let module;
        try{module=await import("./dashboard.jsx")}
        catch{throw Error("Overview module unavailable. Reconnect or reload to fetch a compatible release.")}
        if(request!==generation.current)return;
        replace(()=>module.Dashboard);
      }
      if (request === generation.current && !signal?.aborted) {
        if (!signal) setHistoryRevision(n => n + 1);
        setData(next);
      }
    } catch (err) {
      if (request === generation.current && !(err instanceof SessionEnded)) {
        session.current.disconnect();replace(null);setData(null);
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
      <RouteError cancel={disconnect}><React.Suspense fallback={<main aria-busy="true">Opening authenticated overview… <button onClick={disconnect}>Disconnect</button></main>}>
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
        readReport={readReport}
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
        readProfiles={async (options) => {
          try { return await session.current.profilesSnapshot(options); }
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
      /></React.Suspense></RouteError>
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
function renderConsole() {
  const root=createRoot(document.getElementById("root"));
  if(window.location.hash==="#diagnostics"){
    const Diagnostics=React.lazy(()=>import("./diagnostics.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening diagnostics…"><Diagnostics/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#delivery-control"){
    const Delivery=React.lazy(()=>import("./delivery.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening outbox…"><Delivery/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#recommendations"){
    const Manage=React.lazy(()=>import("./recommendations.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening recommendations…"><Manage/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#prediction"){
    const Manage=React.lazy(()=>import("./prediction.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening preparation forecast…"><Manage/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#sharing"){
    const Manage=React.lazy(()=>import("./sharing.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening repository sharing…"><Manage/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#policy-trial"){
    const Manage=React.lazy(()=>import("./policy-trial.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening policy trial…"><Manage/></React.Suspense></RouteError>);
  }else if(window.location.hash.split("?")[0]==="#workflow-detail"){
    const Manage=React.lazy(()=>import("./workflow-detail.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening workflow performance…"><Manage/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#budget-settings"){
    const Manage=React.lazy(()=>import("./budget-settings.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening budget review…"><Manage/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#chargeback"){
    const Manage=React.lazy(()=>import("./chargeback.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening monthly charges…"><Manage/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#summaries"){
    const Manage=React.lazy(()=>import("./summaries.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening scheduled summaries…"><Manage/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#retention"){
    const Manage=React.lazy(()=>import("./retention.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening retention review…"><Manage/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#bulk"){
    const Manage=React.lazy(()=>import("./bulk.jsx"));
    root.render(<React.Suspense fallback="Opening batch configuration…"><Manage/></React.Suspense>);
  }else if(window.location.hash==="#upgrade"){
    const Manage=React.lazy(()=>import("./upgrade.jsx"));
    root.render(<React.Suspense fallback="Opening release review…"><Manage/></React.Suspense>);
  }else if(window.location.hash==="#worker-control"){
    const Manage=React.lazy(()=>import("./workers.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening workers…"><Manage/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#operator"){
    const Discovery=React.lazy(()=>import("./capabilities.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening discovery…"><Discovery/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#sizing"){
    const Sizing=React.lazy(()=>import("./sizing.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening profile trials…"><Sizing/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#maintenance"){
    const Maintenance=React.lazy(()=>import("./maintenance.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening maintenance…"><Maintenance/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#recovery"){
    const Recovery=React.lazy(()=>import("./recovery.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening recovery…"><Recovery/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#fleet-document"){
    const Policy=React.lazy(()=>import("./fleet-document.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening policy…"><Policy/></React.Suspense></RouteError>);
  }else if(window.location.hash==="#team"){
    const Team=React.lazy(()=>import("./team.jsx"));
    root.render(<RouteError><React.Suspense fallback="Opening team access…"><Team/></React.Suspense></RouteError>);
  }else root.render(<App />);
}


if (typeof document !== "undefined") {
  void startOperatorSession(renderConsole).catch(() => {
    document.getElementById("root").textContent = "Unable to verify operator access. Reload to retry.";
  });
}

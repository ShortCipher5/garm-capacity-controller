import React, {useEffect, useRef, useState} from "react";

const states = {
  missing: "Incus is absent. Install the Debian 13 Incus package and dependencies, then initialize only if the new daemon is pristine.",
  pristine: "Incus is installed but unconfigured. Minimal initialization uses the local defaults. Verify the resulting storage and runner networking after setup.",
  pristine_missing_dnsmasq: "Incus is installed but unconfigured. The managed bridge needs dnsmasq, which is not available on the supported system path. No setup change is offered from this inspection.",
  configured: "An existing default profile has a working root storage pool. Preserve this installation; no change is offered.",
  manual_review: "Existing or partial host state was detected. No automatic change is offered. Check the daemon, pool, profile and previous installation before continuing.",
  unsupported: "OS, init system or Incus major version is outside this recipe. No automatic change is offered."
};
const unresolvedHoldCode = "unresolved_installation_hold";
const holdMessage = "Installation on hold: an earlier installation outcome is unknown. You can inspect this host, but inspection does not clear the hold. Contact the operator before trying again.";

const canApplyState = state=>state==="missing" || state==="pristine";
const validReviewDigest = digest=>typeof digest==="string" && /^[a-f0-9]{64}$/.test(digest);
const validDebianVersion = version=>typeof version==="string" && /^[0-9][0-9A-Za-z.+:~\-]{0,127}$/.test(version);

function installationStatus(target) {
  if (target.running===true) return "Running — setup activity is in progress.";
  if (target.unresolved_installation_hold===true) return "Held — not safe to retry.";
  switch (target.last_attempt?.status) {
    case "verified": return "Verified — previous setup finished; inspect this host to verify its current state.";
    case "unknown": return "Unknown — setup may have changed the host. Reload the journal and inspect before considering further work.";
    case "changed": return "Stopped — the host changed since review. Inspect it again.";
    case "preserved": return "Stopped without changing the existing Incus setup.";
    case "refused": return "Stopped — the host did not qualify for the reviewed recipe.";
    default: return target.last_attempt?"Unverified — the recorded outcome is not recognized.":"None recorded.";
  }
}

const workflowSteps=[
  ["verify","Host verification"],
  ["prerequisites","Package and setup prerequisites"],
  ["enrollment","Host enrollment"],
  ["linkage","Repository and pool linkage"],
];
const workflowStates={
  not_configured:"Not configured.",
  review_required:"Stopped for review.",
  verified:"Verified.",
  awaiting_approval:"Awaiting explicit approval.",
  pending:"Pending; completion is not verified.",
  held:"Held; do not retry until resolved.",
  failed:"Failed; inspect status before continuing.",
  complete:"Complete.",
};

function SetupWorkflow({workflow}) {
  if(!workflow || typeof workflow!=="object" || Array.isArray(workflow))return null;
  return <><h5>Reported setup progress</h5>
    <p>These are separate checks. This status does not authorize host changes, repository links or placement.</p>
    <dl>{workflowSteps.map(([key,label])=>{
      const state=Object.hasOwn(workflow,key)?workflow[key]?.state:undefined;
      // Only fixed UI labels are rendered; never echo backend detail that
      // might carry command output or sensitive connection information.
      const status=typeof state==="string" && Object.hasOwn(workflowStates,state)?workflowStates[state]:"Not reported.";
      return <React.Fragment key={key}><dt>{label}</dt><dd>{status}</dd></React.Fragment>;
    })}</dl></>;
}

function BridgeAPTHint({hint}) {
  if (!hint) return null;
  if (hint.status==="unverified_local_candidate" && typeof hint.version==="string" && typeof hint.architecture==="string") {
    return <p>Install-plan preview — not approved, not installed, not verified: a separately reviewed step would install exactly <code>dnsmasq-base {hint.version} ({hint.architecture})</code>, this host’s unverified local APT candidate, to satisfy the missing bridge prerequisite, then inspect again. Minimal initialization would still need its own review. No install is offered from this inspection.</p>;
  }
  if (hint.status==="additional_changes_require_review") {
    return <p>No install-plan preview: local APT did not resolve this as exactly one new install. Review the existing package state or additional changes separately; no guessed install or automatic repair is offered.</p>;
  }
  if (hint.status==="local_metadata_unavailable") {
    return <p>No install-plan preview: a comparable candidate could not be read from this host’s local APT metadata. No guessed install or automatic repair is offered.</p>;
  }
  return null;
}

function readBridgePreviewClock() {
  try {
    const monotonic=performance.now(), wall=Date.now();
    return Number.isFinite(monotonic)&&monotonic>=0&&monotonic<=Number.MAX_SAFE_INTEGER&&
      Number.isSafeInteger(wall)&&wall>0?{monotonic,wall}:null;
  }catch{return null;}
}

function bridgePreviewRemaining(preview, now, previous) {
  if (!now || now.monotonic<previous.monotonic || now.wall<previous.wall)return 0;
  return preview.remainingMs-Math.max(now.monotonic-preview.startedAt.monotonic,now.wall-preview.startedAt.wall);
}

function bridgePreviewFrom(data, startedAt) {
  const p=data.bridge_dependency_preview;
  if (!startedAt || data.report.state!=="pristine_missing_dnsmasq" || data.unresolved_installation_hold===true ||
      p?.status!=="verified_candidate_pending_package_state" || p.package!=="dnsmasq-base" ||
      !validDebianVersion(p.version) ||
      typeof p.architecture!=="string" || !/^[a-z0-9][a-z0-9-]{0,31}$/.test(p.architecture) ||
      !Number.isSafeInteger(p.remaining_ms) || p.remaining_ms<=0 || p.remaining_ms>120000)return null;
  // Both clocks debit the full request from the server's window. Some
  // monotonic clocks pause across OS sleep; wall time may jump or roll back.
  const receivedAt=readBridgePreviewClock();
  const preview={version:p.version,architecture:p.architecture,archiveVerified:p.archive_verified===true,
    remainingMs:p.remaining_ms,startedAt,receivedAt};
  return bridgePreviewRemaining(preview,receivedAt,startedAt)>0?preview:null;
}

export function IncusHostSetup({onDiscoveryHint}) {
  const [targets, setTargets]=useState([]), [id,setID]=useState(""), [review,setReview]=useState(null), [message,setMessage]=useState(""), [busy,setBusy]=useState(false), [approved,setApproved]=useState(false);
  const token=useRef(null), active=useRef(null), previewEpoch=useRef(0);
  useEffect(()=>{
    const restored=event=>{
      if(!event.persisted)return;
      // Also fence a preview whose request began before a BFCache restore.
      previewEpoch.current++;
      setReview(current=>current?.bridgePreview?{...current,bridgePreview:null}:current);
    };
    window.addEventListener("pageshow",restored);
    return ()=>{
      active.current?.abort();active.current=null;
      window.removeEventListener("pageshow",restored);
    };
  },[]);
  const target=targets.find(t=>t.target_id===id);
  const held=target?.unresolved_installation_hold===true;
  const preview=review?.bridgePreview;
  const reviewAvailable=!held && !target?.running && review?.target_id===id &&
    canApplyState(review.report?.state) && validReviewDigest(review.review_digest) &&
    (review.report.state!=="missing" || validDebianVersion(review.report.server_version));
  useEffect(()=>{
    if(!preview)return;
    let previous=preview.receivedAt;
    let timer, expired=false;
    function check() {
      clearTimeout(timer);
      if(expired)return;
      const now=readBridgePreviewClock(), remaining=bridgePreviewRemaining(preview,now,previous);
      if(remaining<=0){
        expired=true;
        setReview(current=>current?.bridgePreview===preview?{...current,bridgePreview:null}:current);
        return;
      }
      previous=now;
      // A visible tab may resume without a focus or visibility event.
      timer=setTimeout(check,Math.min(remaining,1000));
    }
    window.addEventListener("focus",check);
    document.addEventListener("visibilitychange",check);
    check();
    return ()=>{
      clearTimeout(timer);
      window.removeEventListener("focus",check);
      document.removeEventListener("visibilitychange",check);
    };
  },[preview]);
  const showPreview=!held&&preview&&bridgePreviewRemaining(preview,readBridgePreviewClock(),preview.receivedAt)>0;
  const profile=review?.connector_profile;
  const matchedProfile=!held&&review?.report.state==="configured"&&review.connector_route==="authenticated_same_daemon"&&
    typeof profile==="string"&&/^[A-Za-z0-9_-]{1,64}$/.test(profile)&&profile===target?.connector_profile?profile:"";
  function latchHold(targetID){
    setTargets(previous=>previous.map(t=>t.target_id===targetID?{...t,unresolved_installation_hold:true}:t));
  }
  async function send(action){
    if(active.current || (action!=="list"&&!target) || (action==="apply"&&(!reviewAvailable||!approved)))return;
    const secret=token.current.value.trim();token.current.value="";
    if(!/^[a-f0-9]{64}$/.test(secret)){setMessage("Enter the separate Incus setup token for this action.");return;}
    const controller=new AbortController();active.current=controller;setBusy(true);setApproved(false);setMessage("");onDiscoveryHint?.(null);
    const timer=setTimeout(()=>controller.abort(),14000);
    const change=action==="apply";
    let body=action==="list"?null:{target_id:id,action,...(change?{review_digest:review.review_digest,confirm_install:true}:{})};
    setReview(null);
    try{
      const epoch=previewEpoch.current, startedAt=readBridgePreviewClock();
      const response=await fetch("/admin/api/v1/incus-setup",{method:body?"POST":"GET",signal:controller.signal,redirect:"error",cache:"no-store",credentials:"omit",headers:{Authorization:"Bearer "+secret,Accept:"application/json",...(body?{"Content-Type":"application/json"}:{})},...(body?{body:JSON.stringify(body)}:{})});
      const data=await response.json();
      if(active.current!==controller)return;
      if(change&&response.status===409&&data?.code===unresolvedHoldCode){
        // The receipt belongs to the submitted request, not a later selection.
        latchHold(body.target_id);
        return;
      }
      if(!response.ok)throw Error(data.error||"Request unavailable.");
      if(action==="list"){
        if(!Array.isArray(data.targets))throw Error("Invalid target response.");
        setTargets(previous=>{
          const heldIDs=new Set(previous.filter(t=>t.unresolved_installation_hold===true).map(t=>t.target_id));
          return data.targets.map(t=>heldIDs.has(t.target_id)&&t.unresolved_installation_hold!==false?
            {...t,unresolved_installation_hold:true}:t);
        });
        setMessage("Select a target to inspect. List does not contact hosts.");
        return;
      }
      if(data.target_id!==body.target_id)throw Error("Unexpected target in response.");
      if(change){
        if(response.status!==202||data.review_digest!==body.review_digest||data.status!=="unknown")throw Error("Unexpected installation receipt.");
        latchHold(body.target_id);
        setMessage("Installation request recorded; completion is not verified. Reload targets and status to check the outcome.");
        return;
      }
      if(data.report?.outcome!=="observed"||data.report.placement_eligible!==false||!Object.hasOwn(states,data.report.state))throw Error("Unrecognized host observation.");
      // Inspection can discover a hold the list has not seen; only a new
      // explicit target list can clear it.
      if(data.unresolved_installation_hold===true)latchHold(body.target_id);
      const bridgePreview=epoch===previewEpoch.current?bridgePreviewFrom(data,startedAt):null;
      delete data.bridge_dependency_preview;
      setReview({...data,bridgePreview});
    }catch(e){
       if(active.current===controller){
         if(change)latchHold(body.target_id);
         setMessage(change?"Outcome unknown. Reload target status, then inspect. Do not replay a lost request.":String(e.message));
       }
     }
    finally{clearTimeout(timer);if(active.current===controller){active.current=null;setBusy(false);}}
  }
  return <section aria-label="Install or configure Incus"><h4>Install or configure Incus</h4>
    <p>Use a separately approved administrator SSH credential for this step. Supported recipe: Debian 13 with systemd. By default no remote listener or trust is created. A private connector is configured only if explicitly shown below and only during a fresh initialization. This does not enroll capacity or start runners.</p>
    <label>Incus setup token <input type="password" autoComplete="off" ref={token} disabled={busy}/></label>
    <button type="button" disabled={busy} onClick={()=>send("list")}>Load targets and installation status</button>
    <label>Incus setup target <select value={id} disabled={busy} onChange={e=>{setID(e.target.value);setReview(null);setApproved(false);setMessage("");onDiscoveryHint?.(null);}}><option value="">Choose a pinned server</option>{targets.map(t=><option key={t.target_id}>{t.target_id}</option>)}</select></label>
    {target&&<><p>Destination: {target.admin_user}@{target.address}:{target.port}. Host pin: <code>{target.host_key}</code>. Administrator key: <code>{target.admin_key_fingerprint}</code>. Recipe: <code>{target.recipe_sha256}</code>.</p>
    {target.bootstrap&&<p>Fresh host connector: create restricted project <code>{target.bootstrap.project}</code>; attach the verified minimal root pool and managed bridge to its default profile; trust only the client certificate <code>{target.bootstrap.client_certificate_sha256}</code> in this project; then bind the Incus HTTPS listener to <code>{target.bootstrap.listen}</code>. This client can manage resources in the project, not on the entire host. The private key never goes to the server. Existing setups are not modified.</p>}
    <p>Last installation: {installationStatus(target)}</p>
    {held&&<p>{holdMessage}</p>}
    {!review&&<SetupWorkflow workflow={target.workflow}/>}
    <button type="button" disabled={busy||target.running} onClick={()=>send("inspect")}>Inspect host without installing</button></>}
    {review&&<><h5>Read-only host observation</h5><SetupWorkflow workflow={review.workflow}/><p>{states[review.report.state]} {review.report.server_version&&(review.report.state==="missing"?"Debian package candidate: ":"Daemon version: ")+review.report.server_version+"."}</p>
    {review.report.state==="configured"&&<p>Default profile root storage {typeof review.report.root_storage_driver==="string" && /^[a-z][a-z0-9-]{0,31}$/.test(review.report.root_storage_driver)
      ? <><code>{review.report.root_storage_driver}</code>.</>
      : "could not be verified."} Stock GARM supports <code>dir</code>. Guarded scaling requires separately qualified <code>ZFS</code> storage.</p>}
    {review.report.state==="pristine_missing_dnsmasq"&&(showPreview?
      <p>Reviewed Debian candidate: <code>dnsmasq-base {preview.version} ({preview.architecture})</code>.
        {preview.archiveVerified&&" The local archive matched the reviewed checksum."} The package state still needs verification. Nothing was installed or approved.</p>:
      <><p>No current reviewed Debian candidate for this inspection.</p><BridgeAPTHint hint={review.report.bridge_apt_hint}/></>)}
    {review.report.state==="configured"&&held&&<p>Connector handoff is unavailable while installation is on hold. Placement is not enabled.</p>}
    {review.report.state==="configured"&&!held&&<p>Controller connection: {matchedProfile?"authenticated and matched to this server via "+matchedProfile:["unavailable_or_mismatch","authenticated_same_daemon"].includes(review.connector_route)?"could not verify that the configured profile connects to this server":"no verified connector profile supplied"}. Placement is not enabled. {matchedProfile?<a href="#server-discovery" onClick={e=>{if(!e.altKey&&!e.ctrlKey&&!e.metaKey&&!e.shiftKey)onDiscoveryHint?.(matchedProfile);}}>Continue to server discovery and disabled host enrollment</a>:"Verify the configured connector identity before continuing."}</p>}
    {reviewAvailable&&<><h5>Changes awaiting approval</h5><p>Fixed recipe: {review.report.state==="missing"&&<><code>apt-get install incus={review.report.server_version}</code>, then verify the daemon is pristine. </>}<code>incus admin init --minimal</code> runs only while pristine. No custom commands are accepted here. Re-enter the setup token to apply. Installation changes the pinned host; it does not elevate inventory credentials, enroll capacity or start runners.</p>
    <label><input type="checkbox" checked={approved} onChange={e=>setApproved(e.target.checked)}/> I approve these host changes for the pinned target above.</label>
    <button type="button" disabled={busy||!approved} onClick={()=>send("apply")}>Apply reviewed Incus setup</button></>}</>}
    {message&&<p role="status">{message}</p>}
  </section>
}

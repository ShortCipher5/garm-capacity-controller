import React, {useEffect, useRef, useState} from "react";

const states = {
  missing: "Incus is absent. Install the Debian 13 Incus package and dependencies, then initialize only if the new daemon is pristine.",
  pristine: "Incus is installed but unconfigured. Run its local minimal initialization. This uses minimal local defaults, not a ZFS requirement. Runner networking is verified separately.",
  pristine_missing_dnsmasq: "Incus is installed but unconfigured. The managed bridge needs dnsmasq, which is not available on the supported system path. No setup change is offered from this inspection.",
  configured: "An existing default profile has a working root storage pool. Preserve this installation; no change is offered.",
  manual_review: "Existing or partial host state was detected. No automatic change is offered. Check the daemon, pool, profile and previous installation before continuing.",
  unsupported: "OS, init system or Incus major version is outside this recipe. No automatic change is offered."
};
const unresolvedHoldCode = "unresolved_installation_hold";
const holdMessage = "Installation on hold: an earlier installation outcome is unknown. You can inspect this host, but inspection does not clear the hold. Contact the operator before trying again.";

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

function bridgePreviewFrom(data, startedAt) {
  const p=data.bridge_dependency_preview;
  if (data.report.state!=="pristine_missing_dnsmasq" || data.unresolved_installation_hold===true ||
      p?.status!=="verified_candidate_pending_package_state" || p.package!=="dnsmasq-base" ||
      typeof p.version!=="string" || !/^[0-9][0-9A-Za-z.+:~\-]{0,127}$/.test(p.version) ||
      typeof p.architecture!=="string" || !/^[a-z0-9][a-z0-9-]{0,31}$/.test(p.architecture) ||
      !Number.isSafeInteger(p.remaining_ms) || p.remaining_ms<=0 || p.remaining_ms>120000)return null;
  // Conservatively charge the whole existing request, including transfer and
  // parsing, to the server's remaining window. No browser wall clock is used.
  const deadline=startedAt+p.remaining_ms;
  return deadline>performance.now()?{version:p.version,architecture:p.architecture,deadline}:null;
}

export function IncusHostSetup({onDiscoveryHint}) {
  const [targets, setTargets]=useState([]), [id,setID]=useState(""), [review,setReview]=useState(null), [message,setMessage]=useState(""), [busy,setBusy]=useState(false), [approved,setApproved]=useState(false);
  const token=useRef(null), active=useRef(null);
  useEffect(()=>()=>{active.current?.abort();active.current=null;},[]);
  const target=targets.find(t=>t.target_id===id);
  const held=target?.unresolved_installation_hold===true;
  const preview=review?.bridgePreview;
  useEffect(()=>{
    if(!preview)return;
    const expire=()=>setReview(current=>current?.bridgePreview===preview?{...current,bridgePreview:null}:current);
    const check=()=>{if(performance.now()>=preview.deadline)expire();};
    const timer=setTimeout(expire,Math.max(0,preview.deadline-performance.now()));
    window.addEventListener("focus",check);
    document.addEventListener("visibilitychange",check);
    return ()=>{
      clearTimeout(timer);
      window.removeEventListener("focus",check);
      document.removeEventListener("visibilitychange",check);
    };
  },[preview]);
  const showPreview=!held&&preview&&performance.now()<preview.deadline;
  const profile=review?.connector_profile;
  const matchedProfile=!held&&review?.report.state==="configured"&&review.connector_route==="authenticated_same_daemon"&&
    typeof profile==="string"&&/^[A-Za-z0-9_-]{1,64}$/.test(profile)&&profile===target?.connector_profile?profile:"";
  function latchHold(targetID){
    setTargets(previous=>previous.map(t=>t.target_id===targetID?{...t,unresolved_installation_hold:true}:t));
  }
  async function send(action){
    if(active.current || (action!=="list"&&!target) || (action==="apply"&&(held||!approved||!review?.review_digest)))return;
    const secret=token.current.value.trim();token.current.value="";
    if(!/^[a-f0-9]{64}$/.test(secret)){setMessage("Enter the separate Incus setup token for this action.");return;}
    const controller=new AbortController();active.current=controller;setBusy(true);setApproved(false);setMessage("");onDiscoveryHint?.(null);
    const timer=setTimeout(()=>controller.abort(),14000);
    const change=action==="apply";
    let body=action==="list"?null:{target_id:id,action,...(change?{review_digest:review.review_digest,confirm_install:true}:{})};
    setReview(null);
    try{
      const startedAt=performance.now();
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
      if(change){if(response.status!==202||data.review_digest!==body.review_digest||data.status!=="unknown")throw Error("Unexpected installation receipt.");setMessage("Installation request recorded. Reload targets and status to check the outcome.");return;}
      if(data.report?.outcome!=="observed"||data.report.placement_eligible!==false||!Object.hasOwn(states,data.report.state))throw Error("Unrecognized host observation.");
      // Inspection can discover a hold the list has not seen; only a new
      // explicit target list can clear it.
      if(data.unresolved_installation_hold===true)latchHold(body.target_id);
      setReview({...data,bridgePreview:bridgePreviewFrom(data,startedAt)});
    }catch(e){if(active.current===controller)setMessage(change?"Outcome unknown. Reload target status, then inspect. Do not replay a lost request.":String(e.message));}
    finally{clearTimeout(timer);if(active.current===controller){active.current=null;setBusy(false);}}
  }
  return <section aria-label="Install or configure Incus"><h4>Install or configure Incus</h4>
    <p>Use a separately approved administrator SSH credential for this step. Supported recipe: Debian 13 with systemd. By default no remote listener or trust is created. A private connector is configured only if explicitly shown below and only during a fresh initialization. This does not enroll capacity or start runners.</p>
    <label>Incus setup token <input type="password" autoComplete="off" ref={token} disabled={busy}/></label>
    <button type="button" disabled={busy} onClick={()=>send("list")}>Load targets and installation status</button>
    <label>Incus setup target <select value={id} disabled={busy} onChange={e=>{setID(e.target.value);setReview(null);setApproved(false);setMessage("");onDiscoveryHint?.(null);}}><option value="">Choose a pinned server</option>{targets.map(t=><option key={t.target_id}>{t.target_id}</option>)}</select></label>
    {target&&<><p>Destination: {target.admin_user}@{target.address}:{target.port}. Host pin: <code>{target.host_key}</code>. Administrator key: <code>{target.admin_key_fingerprint}</code>. Recipe: <code>{target.recipe_sha256}</code>.</p>
    {target.bootstrap&&<p>Fresh host connector: create restricted project <code>{target.bootstrap.project}</code>; attach the verified minimal root pool and managed bridge to its default profile; trust only the client certificate <code>{target.bootstrap.client_certificate_sha256}</code> in this project; then bind the Incus HTTPS listener to <code>{target.bootstrap.listen}</code>. This client can manage resources in the project, not on the entire host. The private key never goes to the server. Existing setups are not modified.</p>}
    <p>Last installation: {target.last_attempt?.status||"none recorded"}{target.running?" (in progress)":""}.{!held&&" An unknown result may include host changes; inspect before retrying and preserve existing data."}</p>
    {held&&<p>{holdMessage}</p>}
    <button type="button" disabled={busy||target.running} onClick={()=>send("inspect")}>Inspect host without installing</button></>}
    {review&&<><p>{states[review.report.state]} {review.report.server_version&&(review.report.state==="missing"?"Debian package candidate: ":"Daemon version: ")+review.report.server_version+"."}</p>
    {review.report.state==="pristine_missing_dnsmasq"&&(showPreview?
      <p>Reviewed Debian candidate: <code>dnsmasq-base {preview.version} ({preview.architecture})</code>. The package state still needs verification. Nothing was installed or approved.</p>:
      <><p>No current reviewed Debian candidate for this inspection.</p><BridgeAPTHint hint={review.report.bridge_apt_hint}/></>)}
    {review.report.state==="configured"&&held&&<p>Connector handoff is unavailable while installation is on hold. Placement is not enabled.</p>}
    {review.report.state==="configured"&&!held&&<p>Controller connection: {matchedProfile?"authenticated and matched to this server via "+matchedProfile:["unavailable_or_mismatch","authenticated_same_daemon"].includes(review.connector_route)?"could not verify that the configured profile connects to this server":"no verified connector profile supplied"}. Placement is not enabled. {matchedProfile?<a href="#server-discovery" onClick={e=>{if(!e.altKey&&!e.ctrlKey&&!e.metaKey&&!e.shiftKey)onDiscoveryHint?.(matchedProfile);}}>Continue to server discovery and disabled host enrollment</a>:"Verify the configured connector identity before continuing."}</p>}
    {!held&&["missing","pristine"].includes(review.report.state)&&review.review_digest&&<><p>Fixed recipe: <code>apt-get install incus=&lt;reviewed Debian package version&gt;</code> only if missing, then <code>incus admin init --minimal</code> only if pristine. No host credentials or custom commands are accepted here. Re-enter the setup token to apply. Installation is a host change; the restricted inventory helper and separate mTLS connector are not elevated by it.</p>
    <label><input type="checkbox" checked={approved} onChange={e=>setApproved(e.target.checked)}/> I approve these host changes for the pinned target above.</label>
    <button type="button" disabled={busy||!approved} onClick={()=>send("apply")}>Apply reviewed Incus setup</button></>}</>}
    {message&&<p role="status">{message}</p>}
  </section>
}

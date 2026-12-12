import React from "react";
import {ciByteText, ciUsageCoverage, ciUsageDiskView, ciUsageReasonText, ciUsageStateLabel} from "./ci-health-usage.js";

function DiskCounter({label, counter, windowNs}) {
  return <div><dt>{label}</dt><dd>
    {ciByteText(counter.bytes)}
    {counter.covered !== null
      ? <> over {ciUsageCoverage(counter.covered, windowNs) ?? "unknown"} of the job window{counter.complete === false ? " (partial coverage)" : ""}</>
      : <> (coverage not recorded for this counter)</>}
  </dd></div>;
}
function DiskRate({label, counter}) {
  if (!counter?.covered || BigInt(counter.covered) <= 0n) return null;
  const bytes = BigInt(counter.bytes);
  const perSecond = (bytes * 1_000_000_000n) / BigInt(counter.covered);
  const rate = bytes > 0n && perSecond === 0n ? "<1 B" : ciByteText(perSecond);
  return <div><dt>{label}</dt><dd>{rate}/s over measured intervals</dd></div>;
}
function DiskUsage({disk, windowNs}) {
  const view = ciUsageDiskView(disk);
  if (view.state !== "verified") {
    return <div><dt>Disk</dt><dd>{ciUsageReasonText(view.reason)}</dd></div>;
  }
  return <>
    {view.read && <DiskCounter label="Disk read" counter={view.read} windowNs={windowNs} />}
    {view.write && <DiskCounter label="Disk written" counter={view.write} windowNs={windowNs} />}
    <DiskRate label="Average read rate" counter={view.read} />
    <DiskRate label="Average write rate" counter={view.write} />
    {view.used && <div><dt>Disk used</dt><dd>
      sampled peak {ciByteText(view.used.peak)}
      {view.used.samples !== null && <> across {view.used.samples} gauge sample{view.used.samples === 1 ? "" : "s"}</>}
      {view.used.peakAt && <>, peak reached {view.used.peakAt}</>}
      {view.used.latestAt && <>, last gauge sample {view.used.latestAt}</>}
      {" "}(point-in-time gauge, not interval coverage)
    </dd></div>}
  </>;
}
export function ResourceUsage({usage, retained = false, allocation = false}) {
  const measured = usage.measured;
  return <div>
    <dt>{allocation ? "Measured runner allocation" : "Resource usage"}</dt>
    <dd>
      <span className="pill">{retained && usage.reason === "attribution_evidence_mismatch" ? "Unverified" : ciUsageStateLabel(usage.state)}</span>
      {" "}
      <span className="muted">
        {allocation ? "Includes runner overhead during the recorded job window." : usage.state === "verified" || usage.state === "partial"
          ? "Independently attributed to this exact attempt and job."
          : retained && usage.state === "stale" ? "The retained evidence has expired." : ciUsageReasonText(usage.reason)}
      </span>
      {retained && usage.as_of && <div>Evidence observed <time dateTime={usage.as_of}>{usage.as_of}</time></div>}
      {measured && <dl className="ci-health-facts">
        {measured.placement && <>
          <div><dt>Execution server</dt><dd>{measured.placement.server}</dd></div>
          <div><dt>Runner profile</dt><dd>{measured.placement.profile} · revision {measured.placement.revision}</dd></div>
          <div><dt>Runner registration</dt><dd>{measured.placement.runner_id}</dd></div>
        </>}
        <div><dt>Samples</dt><dd>{measured.samples}</dd></div>
        {measured.cpu && <div><dt>CPU</dt><dd>average {measured.cpu.average_millicpu} mCPU, interval peak {measured.cpu.peak_interval_millicpu} mCPU over {ciUsageCoverage(measured.cpu.covered_ns, measured.window_ns)} of the job window{measured.cpu.complete ? "" : " (partial coverage)"}</dd></div>}
        {measured.ram && <div><dt>RAM</dt><dd>time-weighted mean {measured.ram.mean_bytes !== undefined ? <>{ciByteText(measured.ram.mean_bytes)} over {ciUsageCoverage(measured.ram.covered_ns, measured.window_ns)} of the job window</> : "unknown"}, sampled peak {measured.ram.sample_peak_bytes !== undefined ? ciByteText(measured.ram.sample_peak_bytes) : "unknown"}</dd></div>}
        {retained && !measured.cpu && <div><dt>CPU</dt><dd>Unavailable</dd></div>}
        {retained && !measured.ram && <div><dt>RAM</dt><dd>Unavailable</dd></div>}
        <DiskUsage disk={measured.disk} windowNs={measured.window_ns} />
      </dl>}
    </dd>
  </div>;
}

// Construct an allowlisted aggregate. Never redact a serialized TeamView.
export function supportEvidence(view, fields) {
  const count = n => {
    if (!Number.isSafeInteger(n) || n < 0) throw Error("Invalid support count");
    return n;
  };
  const report = {version:1};
  if (fields.usage) report.usage = {
    slots:count(view.charged.runners), cpuMillis:count(view.charged.cpu_millis),
    memoryMiB:count(view.charged.ram_mib), diskMiB:count(view.charged.disk_mib ?? 0)
  };
  if (fields.holds) report.unresolvedOrRetiring = count(view.pools.reduce((n,p)=>n+count(p.held),0));
  return report;
}

export function sameTeam(a,b) {
  return !!a && !!b && ["generation","revision","role","scope","policy_revision","expires_unix"]
    .every(k=>a[k]===b[k]) && (!b.expires_unix || Date.now()<b.expires_unix*1000);
}

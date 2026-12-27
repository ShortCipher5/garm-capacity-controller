// Closed historical trace, one original host and optionally one compatible
// clone. Durations are held fixed. No fetch, policy write or grant code.
export const axes=["cpu_millis","ram_mib","disk_mib","runners"];
const labels=["CPU","RAM","Disk","Slots"];
const valid=n=>Number.isSafeInteger(n)&&n>=0;
export const repository=j=>j.source+"/"+j.repository_id;
export const sizeKey=j=>[j.profile,j.revision,j.allocated_millicpu,j.allocated_ram_mib,j.allocated_disk_mib].join("/");
export function historyTrace(jobs,host,lower=false){
  const trace=[];
  for(const j of jobs){
    const start=Date.parse(j.started_at),end=Date.parse(j.completed_at);
    const size=[Number(j.allocated_millicpu),Number(j.allocated_ram_mib),Number(j.allocated_disk_mib),1];
    const exact=j.queue?.basis==="observed_endpoints";
    if(j.server!==host||j.assignment_conflict||!j.profile||!j.revision||!(end>start)||!j.execution_ns||
      !size.every(n=>valid(n)&&n>0)||!j.queue||(!exact&&!lower))continue;
    const at=start-Number(j.queue.nanoseconds)/1e6;
    if(!Number.isFinite(at)||at>start)continue;
    trace.push({at,runtime:Number(j.execution_ns)/1e6,repo:repository(j),profile:sizeKey(j),size,job:j,exact});
  }
  return trace.sort((a,b)=>a.at-b.at);
}

export function model(trace, budget, options) {
  const {
    clone = false,
    priority = "",
    cap,
    resize,
    standby,
    cold = 0,
    ready = 0,
    groupCap,
    strategy = "first",
    windowHold,
    withdrawn = [],
    addition,
    delay = 0,
  } = options;
  if (
    !trace.length ||
    trace.length > 128 ||
    budget.length !== 4 ||
    !budget.every(valid) ||
    ![cap, groupCap, cold, ready, delay].every(valid) ||
    cold > 86400 ||
    ready > 86400 ||
    (resize && !resize.size.every((n) => valid(n) && n > 0))
  )
    return null;
  const pending = trace
    .map((j, i) => ({
      ...j,
      index: i,
      size: resize?.profile === j.profile ? resize.size : j.size,
    }))
    .sort((a, b) => a.at - b.at);
  if (
    pending.some(
      (j) =>
        !Number.isFinite(j.at) ||
        !(j.runtime > 0) ||
        !Number.isFinite(j.runtime) ||
        j.size.length !== 4 ||
        !j.size.every((n) => valid(n) && n > 0),
    )
  )
    return null;
  const first = pending[0].at;
  const active = [],
    finished = [],
    unserved = [],
    blocks = new Set(),
    reasons = trace.map(() => new Set()),
    witnesses = trace.map(() => new Map()),
    cancelled = [];
  let now=first, busy=0, unused=0;
  const reserved =
    standby &&
    pending.find(
      (j) => j.profile === standby.profile && j.repo === standby.repo && (!j.routes || j.routes.includes(0)),
    );
  const originals = options.machines ?? [budget];
  const machines = clone ? [...originals, addition || budget] : originals;
  if (
    !originals.length ||
    !machines.every((m) => m.length === 4 && m.every(valid))
  )
    return null;
  const online = machines.map((_, i) =>
    i === originals.length ? first + delay * 1000 : first,
  );
  const routable = (j, h) =>
    !withdrawn.includes(h) && (j.removeAt == null || now < j.removeAt) &&
    (h !== originals.length || j.extraRoute !== false) &&
    (!j.routes || j.routes.includes(h === originals.length ? 0 : h));
  if (
    standby &&
    (!reserved ||
      reserved.size.some((n, i) => n > machines[0][i]) ||
      !groupCap ||
      (standby.repo === priority && !cap) ||
      !routable(reserved, 0))
  )
    return null;
  if (
    windowHold &&
    (!reserved ||
      !(windowHold.end > windowHold.start) ||
      windowHold.start < first ||
      !Number.isFinite(windowHold.end))
  )
    return null;
  const share = (j) =>
    active.filter((a) => a.repo === j.repo).length / (j.weight || 1);
  const blocked = (j, cause, competing=[]) => {
    for(const other of competing) {
      const key=other.index+"/"+cause;
      if(!witnesses[j.index].has(key))
        witnesses[j.index].set(key,{index:other.index,cause,at:now});
    }
    blocks.add(cause);
    reasons[j.index].add(cause);
  };

  while (pending.length) {
    for (let i = active.length - 1; i >= 0; i--)
      if (active[i].end <= now) active.splice(i, 1);
    for(let i=pending.length-1;i>=0;i--){
      const j=pending[i];
      if(j.cancelAt!=null && now>=j.cancelAt){
        blocked(j,"Cancelled before placement");
        cancelled.push(j);
        pending.splice(i,1);
      }
    }
    if(!pending.length)break;
    const candidates = pending.filter((j) => j.at <= now);
    const aged = (j) => now - j.at >= 1800000;
    const rank = (j) =>
      j.repo === priority ? Number.MAX_SAFE_INTEGER : j.priority || 0;
    candidates.sort(
      (a, b) =>
        Number(aged(b)) - Number(aged(a)) ||
        (aged(a)
          ? a.at - b.at
          : rank(b) - rank(a) ||
            (options.weighted ? share(a) - share(b) : 0) ||
            a.at - b.at),
    );
    const during =
      !windowHold || (now >= windowHold.start && now < windowHold.end);

    const idle = machines.map((m, h) =>
      m.map(
        (n, i) =>
          n - active.reduce((s, a) => s + (a.host === h ? a.size[i] : 0), 0),
      ),
    );
    // A window cannot preempt work already using the proposed capacity.
    const available = reserved && during && !active.some(a=>a.warm) &&
      routable(reserved,0) && active.length<groupCap &&
      active.filter(a=>a.repo===reserved.repo).length < (reserved.repo===priority?cap:reserved.cap??Infinity) &&
      (!options.multiple || active.filter(a=>a.group===reserved.group).length < (reserved.ceiling??Infinity)) &&
      reserved.size.every((v,i)=>v<=idle[0][i]);
    const scarce = new Map();
    if (strategy === "preserve")
      for (const other of candidates) {
        const fit = idle.flatMap((m, h) =>
          routable(other, h) &&
          online[h] <= now &&
          other.size.every((n, i) => n <= m[i])
            ? [h]
            : [],
        );
        if (fit.length === 1)
          scarce.set(fit[0], [...(scarce.get(fit[0]) || []), other]);
      }
    let started = false;
    for (const j of candidates) {
      const spare =
        available &&
        j.profile === reserved.profile &&
        j.repo === reserved.repo &&
        j.group === reserved.group &&
        j.size.every((n, i) => n === reserved.size[i]) &&
        routable(j, 0);
      if (
        active.filter((a) => a.repo === j.repo).length +
          Number(!!available && j.repo === reserved.repo && !spare) >=
        (j.repo === priority ? cap : (j.cap ?? Infinity))
      ) {
        blocked(j, "Repository",active.filter(a=>a.repo===j.repo));
        continue;
      }
      if (active.length + Number(!!available && !spare) >= groupCap) {
        blocked(j, "Shared ceiling",active);
        continue;
      }
      if (
        options.multiple &&
        j.ceiling != null &&
        active.filter((a) => a.group === j.group).length +
          Number(!!available && j.group === reserved.group && !spare) >=
          j.ceiling
      ) {
        blocked(j, "Group ceiling",active.filter(a=>a.group===j.group));
        continue;
      }
      const fits = [];
      for (let h = 0; h < machines.length; h++) {
        if (!routable(j, h) || online[h] > now) continue;
        const use = !!spare && h === 0;
        // A prepared slot cannot be borrowed on a different route.
        if (spare && !use) continue;
        const left = idle[h].map(
          (n, i) =>
            n -
            j.size[i] -
            (h === 0 && available && !use ? reserved.size[i] : 0),
        );
        const binding = left.findIndex((n) => n < 0);
        if (binding >= 0) {
          blocked(j, labels[binding],active.filter(a=>a.host===h));
          continue;
        }
        const stranded = (scarce.get(h) || []).filter(
          (o) => o !== j && o.size.some((n, i) => n > left[i]),
        ).length;
        const slack = left.reduce((s, n, i) => s + n / machines[h][i], 0);
        fits.push({ host: h, slack, stranded, warm: use });
      }
      if (!fits.length) {
        if (!idle.some((_, h) => routable(j, h) && online[h] <= now))
          blocked(j, "Route or maintenance");
        continue;
      }
      if (strategy !== "first")
        fits.sort(
          (a, b) =>
            (strategy === "preserve" ? a.stranded - b.stranded : 0) ||
            a.slack - b.slack ||
            a.host - b.host,
        );
      const { host, warm } = fits[0];
      const end = now + j.runtime + 1000 * (warm && !windowHold ? ready : cold);
      const row = {
        ...j,
        host,
        end,
        warm,
        start: now,
        wait: (end - j.runtime - j.at) / 1000,
        alternatives: fits.length - 1,
      };
      active.push(row);
      finished.push(row);
      pending.splice(pending.indexOf(j), 1);
      busy += j.runtime*j.size[3];
      started = true;
      break;
    }
    if (started) continue;
    const next = Math.min(
      ...[
        ...active.map((a) => a.end),
        ...pending.flatMap((j) => [j.at,j.cancelAt,j.removeAt]),
        ...online,
        windowHold?.start,
        windowHold?.end,
      ].filter((v) => v > now),
    );
    if (!Number.isFinite(next)) {
      unserved.push(...pending);
      break;
    }
    if(available)unused+=(next-now)/1000;
    now = next;
  }
  const end = Math.max(
    first,
    now,
    ...finished.map((j) => j.end),
    windowHold?.end ?? first,
  );
  const supply = machines.reduce(
    (s, m, i) =>
      s + (withdrawn.includes(i) ? 0 : m[3] * Math.max(0, end - online[i])),
    0,
  );
  // Continue to account after the last placement through the end of
  // the study. Only count intervals when the held capacity actually fits.
  if(reserved){
    const left=Math.max(now,windowHold?.start??first);
    const right=Math.min(end,windowHold?.end??end,reserved.removeAt??end);
    const ticks=[left,...active.map(a=>a.end).filter(t=>t>left && t<right),right].sort((a,b)=>a-b);
    if(right>left)for(let k=0;k<ticks.length-1;k++){
      const running=active.filter(a=>a.end>ticks[k]);
      if(running.some(a=>a.warm) || running.length>=groupCap ||
        running.filter(a=>a.repo===reserved.repo).length>=(reserved.repo===priority?cap:reserved.cap??Infinity) ||
        (options.multiple && running.filter(a=>a.group===reserved.group).length>=(reserved.ceiling??Infinity)))continue;
      if(reserved.size.every((n,i)=>n+running.reduce((s,a)=>s+(a.host===0?a.size[i]:0),0)<=machines[0][i]))
        unused+=(ticks[k+1]-ticks[k])/1000;
    }
  }
  const idleResources=budget.map((_,i)=>machines.reduce((total,m,h)=>{
    if(withdrawn.includes(h))return total;
    const charged=finished.filter(j=>j.host===h).reduce((n,j)=>n+j.size[i]*(j.end-j.start),0);
    return total+(m[i]*Math.max(0,end-online[h])-charged)/1000;
  },0) - (reserved?reserved.size[i]*unused:0));
  const summarize = (field) =>
    [...new Set(trace.map((j) => j[field]))].map((repo) => {
      const waits = finished
        .filter((j) => j[field] === repo)
        .map((j) => j.wait)
        .sort((a, b) => a - b);
      return {
        repo,
        count: waits.length,
        median: waits[Math.ceil(waits.length * 0.5) - 1],
        tail: waits[Math.ceil(waits.length * 0.95) - 1],
        worst: waits.at(-1),
        cancelled: cancelled.filter(j=>j[field]===repo).length,
        unserved: unserved.filter((j) => j[field] === repo).length,
      };
    });
  const placements = trace.map((j, i) => ({
    index: i,
    repo: j.repo,
    job: j.jobID ?? i + 1,
    blockers:[...witnesses[i].values()],
    reason: [...reasons[i]].join(", ") || "Arrival order",
    ...finished.find((a) => a.index === i),
  }));
  return {
    byRepo: summarize("repo"),
    byGroup: summarize("group"),
    placements,
    elapsed:(end-first)/1000,
    idleResources,
    unused,
    cancelled:cancelled.length,
    freeSeconds: Math.max(0, supply - busy) / 1000,
    blocks: [...blocks],
    completed: finished.length,
    unserved: unserved.length,
    warm: finished.filter((j) => j.warm).length,
    utilization: supply > 0 ? busy / supply : null,
  };
}
// Report observed contention at the baseline placement time. Later
// differences without a direct witness remain unattributed.
export function displacement(base,proposal){
  const changed=proposal.placements.filter(r=>{
    const old=base.placements[r.index];
    return r.start!==old.start || r.host!==old.host || r.wait!==old.wait;
  });
  const first=changed.map(r=>Math.min(r.start??Infinity,base.placements[r.index].start??Infinity))
    .sort((a,b)=>a-b)[0];
  return {first,changed,explain(r){
    const b=base.placements[r.index];
    if(b.start==null || r.start<=b.start)return r.reason;
    const other=r.blockers.find(w=>{
      const n=proposal.placements[w.index],old=base.placements[w.index];
      return n.start<=b.start && n.end>b.start && w.at<=b.start &&
        (old.start==null || old.start>b.start || old.end<=b.start || old.host!==n.host);
    });
    if(!other)return r.reason+" · direct displacement unproven";
    const winner=proposal.placements[other.index];
    return other.cause+" · competing placement "+winner.repo+" #"+winner.job;
  }};
}

// Screen the later period separately. A fitting sample never proves a
// smaller machine safe, even when the counters cover the entire window.
export function screen(trace,profile,size,peak){
  const jobs=trace.filter(j=>j.profile===profile).sort((a,b)=>Date.parse(a.job.started_at)-Date.parse(b.job.started_at));
  const split=Math.floor(jobs.length*.7);
  return [jobs.slice(0,split),jobs.slice(split)].map(rows=>{
    let unknown=0,risk=0;
    for(const {job:j} of rows){
      const m=j.measured,disk=peak(j);
      if(j.conclusion!=="success"||Number(m?.cpu?.peak_interval_millicpu)>=size[0]||
        Number(m?.ram?.sample_peak_bytes)>=size[1]*1048576||Number(disk)>=size[2]*1048576)risk++;
      else if(!m?.cpu?.complete||!m?.ram?.complete||!m.ram.sample_peak_bytes||disk===undefined)unknown++;
    }
    return {total:rows.length,risk,unknown};
  });
}

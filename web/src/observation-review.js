// This archive is scoped to one site. Only an exact provider job identity
// may bridge sources. Keep inference and conflicting attempts out of metrics.
export const time = (e) => Date.parse(e.occurred_at);
const sum = (a) => a.reduce((x, y) => x + y, 0);
export function percentile(a, p = 0.95) {
  const known = a.filter(Number.isFinite).sort((a, b) => a - b);
  return known[Math.ceil(known.length * p) - 1];
}
export function grouped(rows, key) {
  const m = new Map();
  for (const row of rows) {
    const k = key(row);
    if (!m.has(k)) m.set(k, []);
    m.get(k).push(row);
  }
  return [...m];
}
const dimensions = [
  "workflow",
  "revision",
  "logical_job",
  "matrix",
  "run_id",
  "attempt",
  "profile",
  "profile_revision",
  "server",
  "group",
  "request_id",
  "runner_id",
];
export function jobEvidence(events) {
  const jobs = grouped(
    events.filter((e) => e.repository && e.job_id),
    (e) => JSON.stringify([e.synthetic, e.repository, e.job_id]),
  )
    .map(([key, rows]) => {
      rows.sort((a, b) => time(a) - time(b) || a.sequence - b.sequence);
      const facts = rows.filter((e) => e.confidence !== "inferred");
      const identity = {
          workflow: undefined,
          revision: undefined,
          logical_job: undefined,
          matrix: undefined,
          run_id: undefined,
          attempt: undefined,
          profile: undefined,
          profile_revision: undefined,
          server: undefined,
          group: undefined,
          request_id: undefined,
          runner_id: undefined,
        },
        conflicts = [];
      for (const d of dimensions) {
        const values = new Set(
          facts
            .filter((e) => e.kind !== "decision" || d === "workflow")
            .map((e) => e[d])
            .filter(Boolean),
        );
        if (values.size > 1) conflicts.push(d);
        else identity[d] = [...values][0];
      }
      const one = (kind) => {
        const matches = facts.filter((e) => e.kind === kind);
        return matches.length === 1 && !conflicts.length
          ? matches[0]
          : undefined;
      };
      const span = (a, b) => {
        const start = one(a),
          end = one(b);
        if (start && end && time(end) >= time(start))
          return (time(end) - time(start)) / 1000;
      };
      const start = one("execution_started"),
        end = one("completed");
      const samples = facts.filter(
        (e) =>
          e.sample &&
          start &&
          end &&
          time(e) >= time(start) &&
          time(e) <= time(end),
      );
      const stats = {};
      for (const field of [
        "cpu_millis",
        "memory_bytes",
        "disk_bytes",
        "temp_bytes",
        "inodes",
        "disk_read_bytes",
        "disk_write_bytes",
        "rx_bytes",
        "tx_bytes",
        "cpu_seconds",
        "memory_stall_bp",
        "io_stall_bp",
        "oom_kills",
        "throttled_nanos",
      ]) {
        const values = samples
          .map((e) => e.sample[field])
          .filter(Number.isFinite);
        if (!values.length) continue;
        const counter = [
          "cpu_seconds",
          "disk_read_bytes",
          "disk_write_bytes",
          "rx_bytes",
          "tx_bytes",
          "throttled_nanos",
        ].includes(field);
        if (counter) {
          const observations = samples.filter((e) =>
            Number.isFinite(e.sample[field]),
          );
          const ordered = observations.every(
            (e, i) =>
              !i ||
              (time(e) > time(observations[i - 1]) &&
                time(e)-time(observations[i-1]) <= 120000 &&
                e.source===observations[i-1].source &&
                values[i] >= values[i - 1]),
          );
          stats[field] = {
            n: values.length,
            delta:
              ordered && values.length >= 2
                ? values.at(-1) - values[0]
                : undefined,
          };
        } else
          stats[field] = {
            peak: Math.max(...values),
            mean: sum(values) / values.length,
            p95: percentile(values),
            n: values.length,
          };
      }
      const covered = samples
        .filter((e) =>
          ["cpu_millis", "memory_bytes", "disk_bytes"].every((k) =>
            Number.isFinite(e.sample[k]),
          ),
        )
        .map(time);
      const duration = span("execution_started", "completed");
      const points = duration ? [time(start), ...covered, time(end)] : [];
      const adequate =
        new Set(covered).size >= 10 &&
        points.slice(1).every((n, i) => n - points[i] <= duration * 100);
      const hit = one("prepared_hit"),
        miss = one("prepared_miss");
      const strategy =
        hit && !miss
          ? "Prepared hit"
          : miss && !hit
            ? "Prepared miss"
            : one("create_requested") && !hit && !miss && !one("preparing")
              ? "Creation observed"
              : "Unknown";
      return {
        key,
        ...identity,
        repository: rows[0].repository,
        job: rows[0].job_id,
        rows,
        conflicts,
        stats,
        growth: Object.fromEntries(
          ["disk_bytes", "temp_bytes", "inodes"].map((k) => {
            const points = samples.filter((e) => Number.isFinite(e.sample[k]));
            return [
              k,
              points.length > 1 && time(points[0]) < time(points.at(-1))
                ? points.at(-1).sample[k] - points[0].sample[k]
                : undefined,
            ];
          }),
        ),
        adequate,
        strategy,
        at: time(start || rows[0]),
        result: end?.result,
        resources: one("reserved")?.resources,
        wait: span("queued", "execution_started"),
        duration,
        prepare: span("preparing", "prepared"),
        startup: span("create_requested", "available"),
        cleanup: span("cleanup", "terminated"),
        charged: span("reserved", "released"),
        total: span("queued", "completed"),
      };
    })
    .sort((a, b) => b.at - a.at);
  // An overlapping original cannot justify two sets of workload readings.
  for (const key of ["runner_id","request_id"]) {
    for (const [,list] of grouped(jobs.filter(j=>j[key] && j.rows.some(e=>e.kind==="execution_started"&&e.confidence!=="inferred")),
      j=>JSON.stringify([j.rows[0].synthetic,j[key]]))) {
      let last;
      for(const j of list.reverse()){
        if(last && (last.duration==null || last.at+last.duration*1000>j.at)){
          for(const row of [last,j]){
            if(!row.conflicts.includes("overlapping ownership"))row.conflicts.push("overlapping ownership");
            row.stats={}; row.growth={};row.adequate=false;
          }
        }
        if(!last || (last.duration!=null && (j.duration==null || j.at+j.duration*1000>last.at+last.duration*1000)))last=j;
      }
    }
  }
  return jobs;
}

// Avoid pooling unlike revisions, retries, incomplete jobs or drifting usage.
// Unknown matrix is different from an explicit producer-supplied "none".
export function fitReview(jobs, limits) {
  const fields = ["cpu_millis", "memory_bytes", "disk_bytes"];
  const ready = jobs.every(
    (j) =>
      [
        "workflow",
        "revision",
        "logical_job",
        "matrix",
        "profile",
        "profile_revision",
        "run_id",
      ].every((k) => j[k]) &&
      j.attempt === 1 &&
      j.adequate &&
      j.result === "success" &&
      fields.every((k) => j.resources?.[k] > 0),
  );
  const cohorts = new Set(
    jobs.map((j) =>
      JSON.stringify([
        j.repository,
        j.workflow,
        j.revision,
        j.logical_job,
        j.matrix,
        j.profile,
        j.profile_revision,
        j.resources,
      ]),
    ),
  );
  if (
    !ready ||
    cohorts.size !== 1 ||
    jobs.length < 6 ||
    new Set(jobs.map((j) => j.run_id)).size !== jobs.length
  )
    return "Need six complete, independent first runs of one revision, leg and allocation";
  if (!limits.every((n) => Number.isSafeInteger(n) && n > 0))
    return "Enter three positive resource limits";
  const ordered = jobs.slice().sort((a, b) => a.at - b.at);
  const hold = ordered.pop();
  if (ordered.some((j) => j.at + j.duration * 1000 >= hold.at))
    return "Need an independent later holdout";
  const baseline = percentile(ordered.map(j=>j.duration),.5);
  if (!(baseline>0) || jobs.some(j=>!(j.duration>0) || j.duration>1.5*baseline))
    return "Long execution tail or missing timing · check runtime first";
  const peak = (j, k) => j.stats[k].peak;
  for (const [i, k] of fields.entries()) {
    const median = percentile(
      ordered.map((j) => peak(j, k)),
      0.5,
    );
    if (peak(hold, k) > 1.5 * median)
      return "Workload changed · review later peak";
    if (ordered.some((j) => 1.2 * peak(j, k) > limits[i]))
      return "Training peak exceeds proposed headroom";
    if (1.2 * peak(hold, k) > limits[i])
      return "Held-out peak exceeds proposed headroom";
  }
  return "Held-out peaks fit · review manually";
}

// Charge only explicitly closed residency intervals or an exact execution.
// Reject overlap per original and concurrent usage above operator supply.
export function residency(events, host, days, slots, amount, asOf, options={}) {
  const {cpu=false, overhead=0, complete=false}=options;
  if (!host || !Number.isInteger(days) || days<1 || days>365 ||
      !Number.isSafeInteger(slots) || slots<1 || slots>100000000 ||
      !Number.isInteger(overhead) || overhead<0 || overhead>100 ||
      !/^\d{1,8}(\.\d{1,2})?$/.test(amount)) return null;
  const start=asOf-days*86400000, price=Math.round(Number(amount)*100);
  const system=Math.floor(price*overhead/100), chargeable=price-system;
  const capacity=BigInt(slots)*BigInt(days*86400000);
  const facts=events.filter(e=>e.server===host && e.request_id && e.confidence!=="inferred");
  const byRequest=new Map(grouped(facts,e=>e.request_id));
  const intervals=[];
  let gaps=events.filter(e=>e.server===host && !e.request_id && e.confidence!=="inferred" &&
    ["reserved","execution_started","prepared","held","idle","unavailable"].includes(e.kind)).length;
  for(const e of facts) {
    if(!["held","idle","unavailable","prepared","cleanup"].includes(e.kind))continue;
    if(!e.until){gaps++;continue;}
    intervals.push({id:e.request_id,repo:e.repository,workflow:e.workflow,kind:e.kind,
      a:time(e),b:Date.parse(e.until),size:e.resources});
  }
  for(const j of jobEvidence(events)){
    if(j.conflicts.length && j.rows.some(e=>e.server===host)){gaps++;continue;}
    if(j.server!==host || !j.request_id || !j.duration)continue;
    const result=j.result==="success"?"success":j.result==="failure"?"failure":
      j.result==="cancelled"?"cancelled":"unknown outcome";
    const kind=j.attempt>1?"retry · "+result:result;
    intervals.push({id:j.request_id,repo:j.repository,workflow:j.workflow,kind,
      a:j.at,b:Math.round(j.at+j.duration*1000),size:j.resources,success:result==="success"});
  }
  // Partition each closed charge around witnessed execution and residency.
  // An open hold never supplies a guessed end time.
  const sizes=new Map();
  for(const [id,rows] of byRequest){
    const reserves=rows.filter(e=>e.kind==="reserved"), releases=rows.filter(e=>e.kind==="released");
    if(reserves.length>1 || releases.length>1)return {conflict:true};
    const r=reserves[0], end=releases[0];
    if(!r && !end)continue;
    if(r)sizes.set(id,r);
    if(!r || !end){gaps++;continue;}
    const a=time(r), b=time(end);
    if(b<=a || (r.repository && end.repository && r.repository!==end.repository))return {conflict:true};
    const fill=(left,right)=>{
      if(right>left)intervals.push({id,repo:r.repository,workflow:r.workflow,
        a:left,b:right,kind:"Reserved · phase unknown",size:r.resources});
    };
    let cursor=a;
    for(const x of intervals.filter(x=>x.id===id && x.a<b && x.b>a).sort((x,y)=>x.a-y.a)){
      if(x.repo && r.repository && x.repo!==r.repository)return {conflict:true};
      fill(cursor,x.a);
      cursor=Math.max(cursor,x.b);
    }
    fill(cursor,b);
  }
  const stops=new Map(), deltas=[], rows=new Map();
  let useful=0,successes=0;
  for(const x of intervals.sort((a,b)=>a.a-b.a)){
    const a=Math.max(start,x.a), b=Math.min(asOf,x.b);
    if(b<=a)continue;
    if(stops.get(x.id)>a)return {conflict:true};
    stops.set(x.id,b);
    if(x.success){useful+=(b-a)/36e5;if(x.b<=asOf)successes++;}
    const field=cpu?"cpu_millis":"runners";
    const receipt=sizes.get(x.id);
    const bound=receipt && time(receipt)<=x.a && (!x.repo || x.repo===receipt.repository);
    const n=x.size?.[field]??(bound?receipt.resources?.[field]:null)??(cpu?null:1);
    if(!Number.isSafeInteger(n) || n<1){gaps++;continue;}
    if(n>slots)return {conflict:true};
    deltas.push([a,n],[b,-n]);
    const key=JSON.stringify([x.repo||null,x.workflow||null,x.kind]);
    rows.set(key,(rows.get(key)||0n)+BigInt(b-a)*BigInt(n));
  }
  let occupied=0;
  for(const [,n] of deltas.sort(([a,x],[b,y])=>a-b||x-y))
    if((occupied+=n)>slots)return {conflict:true};
  let allocated=0;
  const ledger=[...rows].map(([id,units])=>{
    const [repo,workflow,kind]=JSON.parse(id);
    const cents=Number(units*BigInt(chargeable)/capacity);
    allocated+=cents;
    return {repo,key:[repo||"Unattributed",workflow||"—",kind].join(" / "),
      hours:Number(units)/36e5/(cpu?1000:1),cents};
  });
  const residual=chargeable-allocated;
  const unobserved=!complete || gaps>0;
  const totals=new Map();
  for(const x of ledger)if(x.repo)totals.set(x.repo,(totals.get(x.repo)||0)+x.cents);
  const attributed=sum([...totals.values()]);
  const shared=[...totals].map(([repo,cents])=>({repo,cents,
    loaded:cents+(attributed?Number(BigInt(cents)*BigInt(system)/BigInt(attributed)):0)}));
  return {ledger,price,useful,successes,system,shared,residual,gaps,unobserved,
    unassigned:price-attributed,loadedResidual:price-sum(shared.map(x=>x.loaded)),
    hours:slots*days*24/(cpu?1000:1)};
}

// The trace uses complete job durations and contemporaneous candidate
// evidence only. No current host, group, labels or policy are joined here.
export function archiveTrace(jobs, group, revision, sightings = false) {
  const hosts = new Map(),
    trace = [];
  for (const job of jobs) {
    // Repeated positive queue reads establish only a lower bound. Never
    // substitute a sighting when the authoritative pair is contradictory.
    const observed = job.rows.filter(
      (e) =>
        e.kind === "queue_observed" &&
        e.confidence !== "inferred" &&
        time(e) <= job.at,
    );
    const bound =
      job.wait == null &&
      sightings &&
      observed.length > 0 &&
      !job.rows.some((e) => e.kind === "queued" && e.confidence !== "inferred");
    const arrival = bound
      ? Math.min(...observed.map(time))
      : job.at - job.wait * 1000;
    if (
      !job.duration ||
      (job.wait == null && !bound) ||
      !job.group ||
      (group != null && job.group !== group) ||
      !job.profile ||
      !job.resources
    )
      continue;
    const matches = job.rows.filter(
      (e) =>
        e.decision &&
        (!e.group || e.group === job.group) &&
        e.confidence !== "inferred" &&
        e.decision.policy_revision === revision &&
        time(e) <= job.at &&
        time(e) >= arrival,
    );
    if (!matches.length) continue;
    const { decision: d } = matches.at(-1);
    const vector = (r) => [
      r?.cpu_millis,
      r?.memory_bytes,
      r?.disk_bytes,
      r?.runners,
    ];
    const valid = (a) => a.every((v) => Number.isSafeInteger(v) && v > 0);
    const size = vector(job.resources),
      routes = [];
    if (!valid(size)) continue;
    for (const c of d.candidates || []) {
      if (
        !c.eligible ||
        c.profile !== job.profile ||
        !valid(vector(c.capacity))
      )
        continue;
      const budget = vector(c.capacity);
      if (hosts.has(c.server) && String(hosts.get(c.server)) !== String(budget))
        return null;
      hosts.set(c.server, budget);
      routes.push(c.server);
    }
    if (!routes.length) continue;
    trace.push({
      at: arrival,
      lowerBound: bound,
      runtime: job.duration * 1000,
      jobID: job.job,
      group: job.group,
      result: job.result,
      repo: job.repository,
      profile: job.profile,
      size,
      routes,
      weight: d.weight,
      priority: d.priority,
      cap: d.maximum_runners,
      ceiling: d.group_limit,
    });
  }
  if (
    grouped(trace, (j) => j.group).some(
      ([, list]) => new Set(list.map((j) => j.ceiling)).size > 1,
    )
  )
    return null;
  const names = [...hosts.keys()];
  for (const j of trace) j.routes = j.routes.map((id) => names.indexOf(id));
  return {
    trace: trace.sort((a, b) => a.at - b.at),
    names,
    machines: [...hosts.values()],
  };
}

// Historical occupancy needs both endpoints and the same original. Never
// extrapolate an open hold to now or silently fill in an absent resource.
export function occupancyHours(events) {
  const closed = events.filter(
    (e) =>
      e.until &&
      e.request_id &&
      e.server &&
      e.confidence !== "inferred" &&
      ["prepared", "idle", "held", "cleanup", "unavailable"].includes(e.kind),
  );
  const rows = [];
  for (const [, list] of grouped(closed, (e) =>
    JSON.stringify([e.synthetic, e.server, e.request_id]),
  )) {
    list.sort((a, b) => time(a) - time(b));
    const overlap = list.some(
      (e, i) => i > 0 && time(e) < Date.parse(list[i - 1].until),
    );
    for (const e of list) {
      const receipts = events.filter(
        (x) =>
          x.synthetic === e.synthetic &&
          x.kind === "reserved" &&
          x.confidence !== "inferred" &&
          x.request_id === e.request_id &&
          x.server === e.server &&
          x.repository === e.repository &&
          time(x) <= time(e),
      );
      const size =
        e.resources ?? (receipts.length === 1 ? receipts[0].resources : null);
      const hours = (Date.parse(e.until) - time(e)) / 36e5;
      rows.push({
        kind: e.kind,
        server: e.server,
        repo: e.repository,
        request: e.request_id,
        overlap,
        hours: overlap ? undefined : hours,
        usage: ["cpu_millis", "memory_bytes", "disk_bytes"].map((k, i) =>
          !overlap && size?.[k] != null
            ? (hours * size[k]) / (i ? 2 ** 30 : 1000)
            : undefined,
        ),
      });
    }
  }
  return rows;
}

export function cleanupEvidence(events) {
  const same = (a, b) =>
    ["repository", "server", "pool", "request_id"].every(
      (k) => a[k] && a[k] === b[k],
    ) && a.synthetic === b.synthetic;
  return events
    .filter((e) => e.kind === "withdrawn" && e.confidence !== "inferred")
    .map((e) => {
      const matches = events.filter(
        (x) =>
          x.kind === "cleanup_verified" &&
          x.confidence === "provider" &&
          same(e, x) &&
          time(x) >= time(e),
      );
      return {
        event: e,
        verified: matches.length === 1 ? matches[0] : undefined,
      };
    });
}
export function workflowRoutes(events) {
  const latest = new Map(), groups = new Map();
  for (const event of events) {
    if (event?.source !== "stock-lane-planner" || event.kind !== "decision" ||
        event.confidence !== "controller" || !event.repository || !event.workflow ||
        !event.job_id || !event.decision || !Number.isFinite(time(event))) continue;
    const id = JSON.stringify([event.synthetic, event.repository, event.job_id]);
    const previous = latest.get(id);
    if (!previous || time(event) > time(previous) ||
        (time(event) === time(previous) && event.sequence > previous.sequence)) latest.set(id, event);
  }
  for (const e of latest.values()) {
    const labels = Array.isArray(e.labels) && e.labels.every(l => typeof l === "string")
      ? [...new Set(e.labels.map(l => l.toLowerCase()))].sort() : [];
    const key = JSON.stringify([e.synthetic, e.repository, e.workflow, e.revision, labels]);
    if (!groups.has(key)) groups.set(key, {
      synthetic:e.synthetic === true, repository:e.repository, workflow:e.workflow, revision:e.revision, labels,
      jobs:0, unrouted:0, routes:new Map(), profiles:new Set(),
    });
    const row = groups.get(key);
    row.jobs++;
    const choices = (Array.isArray(e.decision.candidates) ? e.decision.candidates : []).filter(c =>
      c?.eligible === true && c.pool && c.server);
    if (!choices.length) row.unrouted++;
    for (const c of choices) {
      row.routes.set(JSON.stringify([c.pool,c.server,c.profile]), c);
      row.profiles.add(c.profile || "");
    }
  }
  return [...groups.values()].map(r => ({
    ...r, routes:[...r.routes.values()],
    suggestion: !r.labels.length ? "Check requested labels"
      : !r.routes.size ? "Review workflow approval, labels and blocked routes"
      : r.unrouted ? "Check jobs without a verified fit"
      : r.profiles.size === 1 && !r.profiles.has("") ? "Review " + [...r.profiles][0]
      : "Compare eligible profiles and measured use",
  })).sort((a,b) => b.unrouted-a.unrouted || b.jobs-a.jobs);
}

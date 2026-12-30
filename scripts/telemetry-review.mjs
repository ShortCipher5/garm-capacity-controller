// Offline, disposable streams only. Never emit producer or repository identifiers.
import {readFileSync} from "node:fs";
import {pathToFileURL} from "node:url";

const roles = ["observer", "gateway", "writer", "unknown"];
const counters = () => ({accepted:0, rejected:0, duplicate:0, late:0, skew:0,
  delayed:0, maxLag:0, totalLag:0});

function compare(samples, incidents, rule, gap) {
  const transitions = [], openings = [];
  let state = "clear", since, last, lastSource;
  function change(next, at) {
    if (next !== state) transitions.push({state:next, at});
    state = next;
  }
  for (const {at,value,source} of samples) {
    if (last !== undefined && state === "pending" &&
        (at - last > gap || source - lastSource > gap)) change("unknown", Math.min(at, last + gap));
    if (value >= rule.threshold) {
      if (state !== "active" && state !== "pending") {
        since = source;
        change("pending", at);
      }
      if (state === "pending" && source - since >= rule.duration) {
        openings.push(at);
        change("active", at);
      }
    } else if (state === "active") change("resolved", at);
    else if (state === "pending" || state === "unknown") change("clear", at);
    last = at;
    lastSource = source;
  }
  const times = incidents.map(([start,end]) => openings.filter(t=>t>=start && t<end).map(t=>t-start));
  return {rule:{threshold:rule.threshold,duration:rule.duration}, transitions, state,
    missed:times.filter(a=>!a.length).length, repeated:times.reduce((n,a)=>n+Math.max(0,a.length-1),0),
    falseAlerts:openings.filter(t=>!incidents.some(([a,b])=>t>=a && t<b)).length,
    noticeSeconds:times.map(a=>a[0]??null)};
}

export function review({events, incidents, rules, gap, revision}) {
  const count = n=>Number.isSafeInteger(n)&&n>=0;
  if (!count(revision)||!count(gap)||!gap||events.length>50000||rules.length>16||
      rules.some(r=>!count(r.threshold)||!count(r.duration))||
      incidents.some(([a,b])=>!count(a)||!count(b)||b<=a)) throw Error("Invalid stream bounds");
  const series = Object.fromEntries(roles.map(role=>[role,counters()]));
  const seen = new Set(), samples = [];
  let previous = -1;
  for (const e of events) {
    const role = roles.includes(e?.role) ? e.role : "unknown";
    const row = series[role];
    if (role==="unknown" || !count(e.id) || !count(e.at) || !count(e.ingested) ||
        !count(e.value) || e.ingested < previous) {row.rejected++; continue;}
    previous = e.ingested;
    const key = role+"/"+e.id;
    if (seen.has(key)) {row.duplicate++; continue;}
    seen.add(key);
    const lag = e.ingested-e.at;
    if (lag<0) {row.skew++; continue;}
    row.maxLag = Math.max(row.maxLag,lag);
    row.totalLag += lag;
    if (lag>gap || role==="observer" && e.at<= (samples.at(-1)?.source??-1)) {row.late++; continue;}
    if (lag>0) row.delayed++;
    row.accepted++;
    if (role==="observer") samples.push({at:e.ingested,value:e.value,source:e.at});
  }
  const totals = Object.fromEntries(["accepted","rejected","duplicate","late","skew"].map(k=>
    [k,Object.values(series).reduce((n,row)=>n+row[k],0)]));
  return {revision, input:events.length, totals, series, seriesBudget:roles.length*Object.keys(counters()).length,
    comparisons:rules.map(rule=>compare(samples,incidents,rule,gap))};
}

if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href)
  console.log(JSON.stringify(review(JSON.parse(readFileSync(0,"utf8"))),null,2));

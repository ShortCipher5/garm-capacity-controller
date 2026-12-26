// A counterfactual inventory with fixed, queued jobs. A row is eligible
// independently, never dispatched or counted as a completed job.
const jobs = [
  {id:"A1",repo:"A",workflow:"build",sites:["North"],slots:1,arrival:0},
  {id:"A2",repo:"A",workflow:"package",sites:["North"],slots:2,arrival:4},
  {id:"B1",repo:"B",workflow:"lint",sites:["North","South"],slots:1,arrival:0},
  {id:"C1",repo:"C",workflow:"publish",sites:["South"],slots:1,arrival:2},
];

export function siteLoss({visibility,review,retire,end,south,extra}) {
  if (![visibility,review,retire,end,south].every(n => Number.isSafeInteger(n) && n>0 && n<=1440) ||
      !(visibility < review && review < retire && retire < end) || ![1,2,3].includes(south) ||
      !["","build","package"].includes(extra)) return null;
  const events = [
    {at:0,seq:4,kind:"lost",note:"North unreachable. Preserve N1 and N2."},
    {at:visibility,seq:6,kind:"visible",note:"North visible. Writer ownership and inventory pending."},
    {at:visibility+0.5,seq:5,kind:"retired",note:"Late release report for N2"},
    {at:review,seq:7,kind:"review",note:"Post-barrier inventory verified. N1 remains active. N2 remains uncertain."},
    {at:retire,seq:8,kind:"retired",note:"Independent retirement receipt for N2. N1 remains active."},
  ];
  const rows = [], byRepo = new Map();
  let watermark=0, visible=false, verified=false, retained=2;
  const cuts = [...new Set([...jobs.map(j=>j.arrival), ...events.map(e=>e.at),end])].sort((a,b)=>a-b);
  for (let i=0;i<cuts.length-1;i++) {
    const at=cuts[i], until=cuts[i+1], event=events.find(e=>e.at===at);
    let note=event?.note || "New queue observation";
    if(event) {
      if(event.seq<=watermark) note+=" ignored as stale";
      else {
        watermark=event.seq;
        visible=event.kind!=="lost";
        verified=["review","retired"].includes(event.kind);
        if(event.kind==="retired")retained=1;
      }
    }
    const free={North:verified?3-retained:0,South:south};
    const queued=jobs.filter(j=>j.arrival<=at);
    const eligibility=queued.map(j=>{
      const routes=j.workflow===extra?[...j.sites,"South"]:j.sites;
      const available=routes.filter(s=>free[s]>=j.slots);
      if(!byRepo.has(j.repo))byRepo.set(j.repo,{repo:j.repo,withoutAny:0,jobMinutes:0});
      const totals=byRepo.get(j.repo);
      if(!available.length)totals.jobMinutes+=until-at;
      return {job:j.id,repo:j.repo,available};
    });
    for(const totals of byRepo.values()) {
      if(!eligibility.some(j=>j.repo===totals.repo && j.available.length)) totals.withoutAny+=until-at;
    }
    rows.push({at,until,note,visible,verified,retained,free,eligibility});
  }
  return {rows,totals:[...byRepo.values()]};
}

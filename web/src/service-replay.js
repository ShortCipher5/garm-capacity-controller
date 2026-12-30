// A closed teaching fixture. No site data, wall clock, persisted state or
// mutation endpoint. Each positive retirement is supplied by the fixture.
const fixture=[
  {team:"busy",tier:"standard",arrival:0,duration:12},
  {team:"busy",tier:"urgent",arrival:1,duration:4},
  {team:"busy",tier:"standard",arrival:2,duration:8},
  {team:"quiet",tier:"urgent",arrival:3,duration:6},
  {team:"busy",tier:"urgent",arrival:6,duration:3},
  {team:"quiet",tier:"standard",arrival:18,duration:5},
];
const limits={busy:{normal:1,protected:1},quiet:{normal:2,protected:1}};
const maximum={standard:10,urgent:2};

function replay(borrow,reader){
  let active=[],waiting=[];
  const rows=[];
  let nextLoan=0;
  for(let tick=0;tick<60;tick++){
    active=active.filter(x=>x.receipt!==tick);
    waiting.push(...fixture.filter(j=>j.arrival===tick));
    // Honor queued owners first. A loan is non-preemptible and can use
    // only an independently idle, unprotected slot for this whole job.
    for(const borrowed of [false,true]){
      for(const job of [...waiting]){
        if(active.length>=3)break;
        const limit=limits[job.team];
        const own=active.filter(x=>x.team===job.team).length;
        const needsLoan=own>=limit.normal;
        if(needsLoan!==borrowed)continue;
        if(borrowed){
          const quiet=active.filter(x=>x.team==="quiet").length;
          if(!borrow||job.team!=="busy"||tick<nextLoan||active.some(x=>x.borrowed)||
            waiting.some(x=>x.team==="quiet")||Math.max(quiet,limits.quiet.protected)>=limits.quiet.normal)continue;
          nextLoan=tick+10;
        }
        waiting.splice(waiting.indexOf(job),1);
        active.push({team:job.team,borrowed,receipt:tick+job.duration});
        if(job.team===reader)rows.push({tier:job.tier,wait:tick-job.arrival,borrowed});
      }
    }
  }
  return Object.keys(maximum).map(tier=>{
    const jobs=rows.filter(x=>x.tier===tier);
    const demand=fixture.filter(j=>j.team===reader&&j.tier===tier).length;
    return {tier,demand,started:jobs.length,unserved:demand-jobs.length,
      maximum:maximum[tier],met:jobs.filter(x=>x.wait<=maximum[tier]).length,
      borrowed:jobs.filter(x=>x.borrowed).length,
      longest:jobs.length?Math.max(...jobs.map(x=>x.wait)):null};
  });
}

export function quotaComparison(reader){
  if(reader!=="busy"&&reader!=="quiet")throw Error("Unknown synthetic scope");
  const fixed=replay(false,reader),proposal=replay(true,reader);
  return fixed.map((row,i)=>({tier:row.tier,fixed:row,proposal:proposal[i],
    change:proposal[i].met-row.met}));
}

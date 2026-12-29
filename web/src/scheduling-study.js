import {model,displacement} from "./history-replay.js";

// All synthetic times below are seconds. Capacity is mCPU, MiB RAM,
// MiB disk and slots. Routes are explicit, never inferred from free space.
const small=[1000,2048,4096,1], medium=[2000,4096,8192,1], heavy=[4000,8192,16384,1];
const wide=[4000,8192,16384,3], narrow=[2000,4096,8192,2];
function arrival(jobID,repo,at,duration,profile="S",routes=[0],group="X",fields={}){
  return {jobID,repo,at:at*1000,runtime:duration*1000,size:{S:small,M:medium,H:heavy}[profile],
    profile,routes,group,weight:1,priority:0,result:"success",...fields};
}
function run(trace,machines,options={}) {
  const slots=machines.reduce((n,m)=>n+m[3],0);
  return model(trace,machines[0],{machines,cap:slots,groupCap:slots,weighted:true,multiple:true,...options});
}
const preferred=(trace,repo)=>trace.map(j=>({...j,weight:j.repo===repo?2:1}));

export function studies(){
  const result=[];
  function compare(name,trace,machines,proposal,options={},initial={}) {
    const base=run(trace,machines,initial);
    const change=run(proposal,machines,options);
    result.push({name,trace,proposal,base,change,machines,delta:displacement(base,change)});
  }
  // Prior running work commits on the only routes before the burst.
  const initial=[arrival("A0","A",0,300),arrival("B0","B",0,300),
    arrival("C0","C",0,10),arrival("A1","A",1,30),arrival("B1","B",2,30),
    arrival("D1","D",3,20,"S",[])];
  compare("Equal versus preferred B",initial,[wide],preferred(initial,"B"));
  const burst=[...initial,...Array.from({length:24},(_,i)=>
    arrival("Q"+i,i%2?"B":"A",4+i*3,30))];
  compare("Sustained burst",burst,[wide],preferred(burst,"B"));
  const sizes=[arrival("S1","A",0,100,"S",[0,1]),arrival("H1","B",0,100,"H"),
    arrival("M1","C",1,40,"M",[1])];
  compare("Preserve the only heavy route",sizes,[wide,narrow],sizes,{strategy:"preserve"});
  const cost=[arrival("S1","A",0,100,"S",[0,1]),arrival("H1","B",0,20,"H"),
    ...Array.from({length:4},(_,i)=>arrival("M"+i,"C",1,20,"M",[1]))];
  compare("Heavy preference delays medium burst",cost,[wide,narrow],cost,{strategy:"preserve"});
  // B has X and Y membership. Each job has exactly one original route.
  const members=[arrival("B-X","B",0,120,"S",[0],"X"),arrival("B-Y","B",0,90,"S",[0],"Y"),
    arrival("A-X","A",1,40),arrival("C-Y","C",1,40,"S",[0],"Y"),
    arrival("B-Y2","B",2,40,"S",[0],"Y")].map(j=>({...j,ceiling:2}));
  compare("Shared physical slots · remove B from Y at 30 s",members,[narrow],
    preferred(members,"B").map(j=>j.group==="Y" && j.repo==="B"?{...j,removeAt:30000}:j));
  compare("One slot per group",members,[narrow],members.map(j=>({...j,ceiling:1})));
  compare("Shared groups · weight B only",members,[narrow],preferred(members,"B"));
  for(const seconds of [1799,1800,1801]){
    const edge=[arrival("A0","A",0,seconds,"H"),arrival("H","B",0,80,"H"),
      ...Array.from({length:32},(_,i)=>arrival("S"+i,"C",1+60*i,20,"S",[0],"Y",{priority:2}))];
    compare("Aging at "+seconds+" s",edge,[wide],preferred(edge,"C"));
  }
  /** @type {[string,number,boolean][]} */
  const scenarios=[["On time",0,false],["Late",120,false],["Maintenance",0,true]];
  for(const [name,offset,maintenance] of scenarios){
    const stream=[arrival("Routine","A",0,80,"S",[0,1]),arrival("Urgent","C",5,10,"S",[0,1],"X",{priority:3}),
      arrival("Release","B",10+offset,20),arrival("Cancelled","B",6,20,"S",[0],"X",{cancelAt:7000})];
    // Cancellation is known before the queue becomes eligible.
    stream[3].routes=[];
    stream.sort((a,b)=>a.at-b.at);
    const common={withdrawn:maintenance?[1]:[]};
    const hold={standby:{repo:"B",profile:"S"},windowHold:{start:0,end:60000}};
    compare(name+" release window",stream,[small,small],stream,{...common,...hold},common);
    if(name==="Late")continue;
    const missed=stream.filter(j=>j.jobID!=="Release");
    // A later release identifies the eligible lane after the missed window.
    missed.push(arrival("Next","B",150,20));
    missed.sort((a,b)=>a.at-b.at);
    compare(name+" missed release",missed,[small,small],missed,{...common,...hold},common);
  }
  return result;
}

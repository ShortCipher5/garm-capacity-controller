// Store only digests of already authorized choices. No names, repository
// IDs, links, tokens or approvals are restored from browser storage.
const key="garm.plan.v1";
const lifetime=7*86400000;
export async function digest(fields){
  const bytes=new TextEncoder().encode(JSON.stringify(fields));
  const hash=new Uint8Array(await crypto.subtle.digest("SHA-256",bytes));
  return Array.from(hash,b=>b.toString(16).padStart(2,"0")).join("");
}
export function savedPlan(){
  try{
    const value=JSON.parse(localStorage.getItem(key));
    if(value&&Number.isSafeInteger(value.created)&&value.created<=Date.now()&&Date.now()-value.created<lifetime&&
      Array.isArray(value.rows)&&value.rows.length<=1000&&value.rows.every(r=>/^[a-f0-9]{64}$/.test(r?.id)&&/^[a-f0-9]{64}$/.test(r?.name)))return value;
    localStorage.removeItem(key);
  }catch{}
  return null;
}
export function discardPlan(){localStorage.removeItem(key);}
async function references(row){
  return {id:await digest([row.owner_id,row.id]),name:await digest([row.owner_id,row.id,row.owner,row.name]),linked:!!row.registration};
}
export async function savePlan(plan){
  const rows=await Promise.all(plan.map(references));
  localStorage.setItem(key,JSON.stringify({created:Date.now(),rows}));
}
export async function resumePlan(rows,plan){
  const index=new Map();
  await Promise.all(rows.map(async row=>{const ref=await references(row);index.set(ref.id,{row,ref});}));
  const matches=[],changed=[];
  let unavailable=0;
  for(const old of plan.rows){
    const found=index.get(old.id);
    if(!found)unavailable++;
    else if(old.name!==found.ref.name)changed.push(found.row);
    else matches.push(found.row);
  }
  return {matches,changed,unavailable,previous:plan.rows.filter(r=>r.linked).length};
}

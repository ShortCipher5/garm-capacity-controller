export function operationID(){
  return [...crypto.getRandomValues(new Uint8Array(32))].map(n=>n.toString(16).padStart(2,"0")).join("");
}

export async function control(path,token,body,signal){
  const headers={"Accept":"application/json"};
  if(token)headers.Authorization="Bearer "+token;
  if(body)headers["Content-Type"]="application/json";
  const r=await fetch("/admin/api/v1/"+path,{method:body?"POST":"GET",body:body&&JSON.stringify(body),
    headers,signal,cache:"no-store",credentials:"same-origin",redirect:"error",mode:"same-origin",referrerPolicy:"same-origin"});
  if(!r.ok)throw Error("Access denied or stale selection. Reload current state.");
  return r.json();
}
export function downloadJSON(name,data){
  const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));
  const a=document.createElement("a");
  a.href=url;a.download=name+".json";a.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}

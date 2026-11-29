const canonicalID=(input)=>typeof input==="string"&&/^[1-9][0-9]{0,18}$/.test(input)&&BigInt(input)<=9223372036854775807n;
const revision=(input)=>typeof input==="string"&&/^[a-f0-9]{64}$/.test(input);
const slug=(input)=>typeof input==="string"&&/^(?!\.{1,2}$)[A-Za-z0-9_.-]{1,100}$/.test(input);
const uuid=(input)=>typeof input==="string"&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(input)&&input!=="00000000-0000-0000-0000-000000000000";

export async function submitRepositoryEnrollment(token,request,{signal,fetcher=globalThis.fetch}={}) {
 const {action,github_id}=request;
 if(!revision(token)||!canonicalID(github_id)||!["review","register","recover","stage","attach"].includes(action)||action!=="review"&&!revision(request.revision)||action==="attach"&&(!Number.isSafeInteger(request.budget_policy_revision)||request.budget_policy_revision<0)) {
  throw new Error("Review the repository and enter the separate management token.");
 }
 let response;
 try {
  response=await fetcher("/admin/api/v1/repository-enrollment",{
   method:"POST",headers:{Authorization:`Bearer ${token}`,"Content-Type":"application/json",Accept:"application/json"},
   body:JSON.stringify({action,github_id,...(action==="review"?{}:{revision:request.revision}),...(action==="attach"?{budget_policy_revision:request.budget_policy_revision}:{})}),
   credentials:"omit",cache:"no-store",redirect:"error",signal
  });
 } catch {
  throw new Error(action==="review"?"Registration review unavailable.":"Registration outcome unconfirmed. No retry was made. Use the separate recovery action.");
 }
 if(response.status===401)throw new Error("Management token rejected.");
 if(!response.ok)throw new Error(action==="review"?"Repository review unavailable. Check the existing GitHub App grant.":"Could not complete this action. Refresh the review and check the recorded registration/pool status before another write.");
 const v=await response.json();
 if(v?.github_id!==github_id)throw new Error("Repository response did not match the reviewed target.");
 if(action==="review"){
  if(!canonicalID(v.github_owner_id)||!slug(v.owner)||!slug(v.name)||!revision(v.revision)||typeof v.pool_staging_available!=="boolean"||!Number.isSafeInteger(v.budget_policy_revision)||v.budget_policy_revision<0||v.pool_staging_available&&!uuid(v.group_id)||v.existing_pool_id!==undefined&&(!v.pool_staging_available||!uuid(v.existing_pool_id)))throw new Error("Invalid registration review.");
 } else if(!uuid(v.repository_id)||v.registered!==true||v.pool_staged!==(action==="stage"||action==="attach")||v.budget_staged!==(action==="attach")||v.budget_attached!==false||v.active!==false||v.immutable_binding!==false||
  (v.pool_staged&&(!uuid(v.pool_id)||!uuid(v.group_id)))||(v.existing_pool!==undefined&&(!v.pool_staged||v.existing_pool!==true))) {
  throw new Error("Registration confirmation unavailable. Verify the recorded outcome.");
 }
 return v;
}

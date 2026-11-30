const canonicalID=(input)=>typeof input==="string"&&/^[1-9][0-9]{0,18}$/.test(input)&&BigInt(input)<=9223372036854775807n;
const revision=(input)=>typeof input==="string"&&/^[a-f0-9]{64}$/.test(input);
const slug=(input)=>typeof input==="string"&&/^(?!\.{1,2}$)[A-Za-z0-9_.-]{1,100}$/.test(input);
const uuid=(input)=>typeof input==="string"&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(input)&&input!=="00000000-0000-0000-0000-000000000000";

export async function submitRepositoryEnrollment(token,request,{signal,fetcher=globalThis.fetch}={}) {
 const {action,github_id}=request;
 if(!revision(token)||!canonicalID(github_id)||!["review","register","recover","stage","attach","inspect_stage","review_promotion","promote"].includes(action)||action!=="review"&&!revision(request.revision)||action==="promote"&&!revision(request.promotion_revision)||action==="attach"&&(!Number.isSafeInteger(request.budget_policy_revision)||request.budget_policy_revision<0)) {
  throw new Error("Review the repository and enter the separate management token.");
 }
 let response;
 try {
  response=await fetcher("/admin/api/v1/repository-enrollment",{
   method:"POST",headers:{Authorization:`Bearer ${token}`,"Content-Type":"application/json",Accept:"application/json"},
   body:JSON.stringify({action,github_id,...(action==="review"?{}:{revision:request.revision}),...(action==="attach"?{budget_policy_revision:request.budget_policy_revision}:{}),...(action==="promote"?{promotion_revision:request.promotion_revision}:{})}),
   credentials:"omit",cache:"no-store",redirect:"error",signal
  });
 } catch {
  throw new Error(action==="review"?"Registration review unavailable.":"Registration outcome unconfirmed. No retry was made. Use the separate recovery action.");
 }
 if(response.status===401)throw new Error("Management token rejected.");
 if(action==="recover"&&response.status===409){
  let code;try{code=(await response.json())?.code;}catch{/* use the generic recovery advice */}
  if(code==="stock_registration_unverified")throw new Error("The historical receipt is retained, but the recorded GARM repository and GitHub identity could not be verified now. No registration was retried. Restore access to the original repository, then reconcile again.");
 }
 if(!response.ok&&(action==="promote"||action==="review_promotion"))throw new Error("Membership not confirmed. Verify the staged receipt, qualified shared admission and current policy. Check existing group membership before retrying.");
 if(!response.ok)throw new Error(action==="review"?"Repository review unavailable. Check the existing GitHub App grant.":"Could not complete this action. Refresh the review and check the recorded registration/pool status before another write.");
 const v=await response.json();
 if(v?.github_id!==github_id)throw new Error("Repository response did not match the reviewed target.");
 if(action==="review"){
  if(v.registration_readiness!==undefined&&!["ready","recorded","reconcile","existing_unconfirmed","duplicate","garm_unavailable","webhook_secret_unavailable"].includes(v.registration_readiness))throw new Error("Invalid registration readiness.");
  if(!canonicalID(v.github_owner_id)||!slug(v.owner)||!slug(v.name)||!revision(v.revision)||typeof v.pool_staging_available!=="boolean"||!Number.isSafeInteger(v.budget_policy_revision)||v.budget_policy_revision<0||v.pool_staging_available&&!uuid(v.group_id)||v.existing_pool_id!==undefined&&(!v.pool_staging_available||!uuid(v.existing_pool_id)))throw new Error("Invalid registration review.");
 } else if(action==="inspect_stage"){
  if(!uuid(v.repository_id)||!uuid(v.pool_id)||!uuid(v.group_id)||v.active!==false||typeof v.policy_member!=="boolean"||typeof v.promotion_adapter_available!=="boolean"||!Number.isSafeInteger(v.staged_policy_revision)||v.staged_policy_revision<0||!Number.isSafeInteger(v.budget_policy_revision)||v.budget_policy_revision<0)throw new Error("Stage status unavailable.");
 } else if(action==="promote"||action==="review_promotion"){
  if(v.recovered_membership!==undefined&&typeof v.recovered_membership!=="boolean"||!uuid(v.repository_id)||!uuid(v.pool_id)||!uuid(v.group_id)||v.active!==false||v.budget_attached!==(action==="promote")||!revision(v.promotion_revision)||!Number.isSafeInteger(v.max_runners)||v.max_runners<1||v.max_runners>1000000||!Number.isSafeInteger(v.budget_policy_revision)||v.budget_policy_revision<0||action==="promote"&&v.promotion_revision!==request.promotion_revision)throw new Error("Membership confirmation unavailable.");
 } else if(!uuid(v.repository_id)||v.registered!==true||v.pool_staged!==(action==="stage"||action==="attach")||v.budget_staged!==(action==="attach")||v.budget_attached!==false||v.active!==false||v.immutable_binding!==false||
  (v.pool_staged&&(!uuid(v.pool_id)||!uuid(v.group_id)))||(v.existing_pool!==undefined&&(!v.pool_staged||v.existing_pool!==true))) {
  throw new Error("Registration confirmation unavailable. Verify the recorded outcome.");
 }
 return v;
}

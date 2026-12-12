const id = v => typeof v === 'string' && v.length > 0 && v.length <= 128;
const integer = v => Number.isSafeInteger(v) && v >= 0;
export const validMappingSize = r => r && ['cpu_millis','ram_mib','disk_mib'].every(k=>integer(r[k])&&r[k]>0) && r.cpu_millis%1000===0 && r.runners===1;
function validAllowedSizes(sizes) {
 if (sizes === undefined) return true;
 if (!sizes || typeof sizes !== "object" || Array.isArray(sizes)) return false;
 const entries = Object.entries(sizes);
 return entries.length > 0 && entries.length <= 1000 && entries.every(([name, resources]) => id(name) && validMappingSize(resources));
}

export function eligibleMappingSizes(profiles, recipe, fleetGeneration) {
 return profiles.filter(profile => {
  if (profile.disk_mib <= 0) return false;
  if (!fleetGeneration && recipe?.purpose!=="prepare_first_birth") return true;
  const allowed = recipe?.allowed_sizes?.[profile.name];
  return allowed?.runners === 1 && ["cpu_millis","ram_mib","disk_mib"].every(key => allowed[key] === profile[key]);
 });
}

const digest = v => typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
function validBirthReceipt(b) {
 return b && digest(b.receipt_sha256) && [b.scope?.host,b.scope?.pool_id,b.scope?.repository_id,b.scope?.group_id,b.size_profile].every(id) && validMappingSize(b.resources);
}

export function validatePoolMappings(v) {
 if (!v || v.configuration_only!==true || typeof v.writes_enabled!=='boolean' || !Array.isArray(v.recipes) || v.recipes.length>1000 || !Array.isArray(v.profiles) || v.profiles.length>1000 || !v.recipes.every(r=>id(r.id)&&id(r.pool)&&validAllowedSizes(r.allowed_sizes)&&/^[a-f0-9]{64}$/.test(r.revision)) || new Set(v.recipes.map(r=>r.id)).size!==v.recipes.length || !v.profiles.every(p=>id(p.pool)&&id(p.repository)&&id(p.size_profile)&&integer(p.sequence)&&p.sequence>0&&validMappingSize(p.resources)&&Array.isArray(p.hosts)&&p.hosts.every(id)) || new Set(v.profiles.map(p=>p.pool)).size!==v.profiles.length) throw new Error('Unsupported pool mapping response.');
 if ((v.birth_scopes != null && (!Array.isArray(v.birth_scopes) || v.birth_scopes.length>128 || !v.birth_scopes.every(validBirthReceipt))) ||
     !v.recipes.every(r=>r.purpose===undefined || (r.purpose==="prepare_first_birth" && [r.host,r.repository,r.group].every(id) && !!r.allowed_sizes))) throw new Error("Unsupported first-birth configuration.");
 return v;
}
export async function registerPoolMapping(token, input, /** @type {import("./client.js").FetchOptions} */ {signal,fetcher=globalThis.fetch}={}) {
 if (!/^[a-f0-9]{64}$/.test(token) || !id(input.recipe)||!id(input.pool)||!/^[a-f0-9]{64}$/.test(input.recipe_revision)||!id(input.size_profile)||!integer(input.expected_sequence)||!validMappingSize(input.resources)) throw new Error('Review the mapping and enter the separate management token.');
 let response;
 try { response=await fetcher('/admin/api/v1/broker-profiles',{method:'POST',headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:JSON.stringify({recipe:input.recipe,recipe_revision:input.recipe_revision,size_profile:input.size_profile,expected_sequence:input.expected_sequence,resources:input.resources}),credentials:'omit',cache:'no-store',redirect:'error',signal}); } catch { throw new Error('Registration outcome unknown. Reload mappings before another action. No retry was made.'); }
 if (response.status===422) throw new Error("This pool has a shared size limit. Drain its runners, refresh inventory and verify its charges reach zero before switching size.");
 if (!response.ok) throw new Error('Registration not confirmed. Reload and review ownership, size and configured native policy.');
 let v;try {v=await response.json();}catch {throw new Error('Registration confirmation unavailable. Reload mappings.');}
 if (input.purpose==="prepare_first_birth") {
  const b=v.birth_scope;
  if(v.saved!==true || v.configuration_only!==true || !validBirthReceipt(b) || b.scope.host!==input.host || b.scope.group_id!==input.group || b.scope.repository_id!==input.repository || b.scope.pool_id!==input.pool || b.size_profile!==input.size_profile || ['cpu_millis','ram_mib','disk_mib','runners'].some(k=>b.resources[k]!==input.resources[k])) throw new Error("First-birth receipt unavailable. Reload the original receipt before another change.");
  return b;
 }
 if(v.saved!==true||v.configuration_only!==true||!v.profile||!integer(v.profile.sequence)||v.profile.sequence<=input.expected_sequence||v.profile.pool!==input.pool||v.profile.size_profile!==input.size_profile||!validMappingSize(v.profile.resources)||['cpu_millis','ram_mib','disk_mib','runners'].some(k=>v.profile.resources[k]!==input.resources[k]))throw new Error('Registration confirmation unavailable. Reload mappings.');
 return v.profile;
}

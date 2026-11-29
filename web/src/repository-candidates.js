// Keep IDs as decimal strings: a GitHub repository ID must never pass through a
// JavaScript Number (which loses precision beyond 2^53).
const slug = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/;
// GitHub permits .github and other punctuation-leading repository names, but
// navigation components are not names. Keep the stricter account-name rule.
const repositoryName = /^(?!\.{1,2}$)[A-Za-z0-9_.-]{1,100}$/;
export function repositoryCandidates(value) {
  if (!value || value.registration_available !== false || !Array.isArray(value.repositories) || value.repositories.length > 1000)
    throw new Error("Unsupported GitHub repository discovery response.");
  const seen = new Set();
  return value.repositories.map(row => {
    if (!row || typeof row.github_id !== "string" || !/^[1-9][0-9]{0,18}$/.test(row.github_id) || BigInt(row.github_id) > 9223372036854775807n ||
      seen.has(row.github_id) || typeof row.owner !== "string" || !slug.test(row.owner) || typeof row.name !== "string" || !repositoryName.test(row.name))
      throw new Error("Invalid GitHub repository identity.");
    seen.add(row.github_id);
    return { github_id:row.github_id,owner:row.owner,name:row.name };
  });
}

export function reviewedRepository(value, expectedID) {
  if (!value || value.github_id !== expectedID || typeof value.archived !== "boolean" || typeof value.disabled !== "boolean" ||
      typeof value.github_owner_id !== "string" || !/^[1-9][0-9]{0,18}$/.test(value.github_owner_id) || BigInt(value.github_owner_id)>9223372036854775807n)
    throw new Error("Invalid reviewed repository.");
  const [row]=repositoryCandidates({registration_available:value.registration_available,repositories:[value]});
  return {...row, github_owner_id:value.github_owner_id, archived:value.archived, disabled:value.disabled};
}

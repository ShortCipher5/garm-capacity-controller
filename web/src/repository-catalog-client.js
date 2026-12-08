import { readCIHealthJSON } from "./ci-health-client.js";

export const repositoryCatalogEndpoint = "/admin/api/v1/github-repository-catalog";
const signedInt64Max = 9223372036854775807n;
const responseLimit = 384 << 10;
const object = (v) => v && typeof v === "object" && !Array.isArray(v);

export function repositoryCatalogID(value) {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value) <= signedInt64Max;
}

export function repositoryCatalogNavigationAvailable(advertised, read) {
  return advertised === true && typeof read === "function";
}

function validateRow(row) {
  if (!object(row) || Object.keys(row).length !== 4 || !repositoryCatalogID(row.id) || !repositoryCatalogID(row.owner_id) ||
      typeof row.owner !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(row.owner) ||
      typeof row.name !== "string" || !/^[A-Za-z0-9._-]{1,100}$/.test(row.name) || row.name === "." || row.name === "..") {
    throw new Error("Unsupported repository catalog.");
  }
  return row;
}

export async function readRepositoryCatalogBody(response, signal, id) {
  const view = await readCIHealthJSON(response, signal, responseLimit);
  if (!object(view) || view.registration_available !== false) throw new Error("Unsupported repository catalog.");
  if (id !== undefined) {
    if (Object.keys(view).length !== 4 || validateRow(view.repository).id !== id ||
        typeof view.archived !== "boolean" || typeof view.disabled !== "boolean") {
      throw new Error("Unsupported repository catalog review.");
    }
    return view;
  }
  if (Object.keys(view).length !== 2 || !Array.isArray(view.repositories) || view.repositories.length > 1000) {
    throw new Error("Unsupported repository catalog.");
  }
  let last = 0n, ownerID;
  for (const row of view.repositories) {
    validateRow(row);
    const id = BigInt(row.id);
    if (id <= last || (ownerID !== undefined && row.owner_id !== ownerID)) throw new Error("Unsupported repository catalog.");
    last = id;
    ownerID = row.owner_id;
  }
  return view;
}

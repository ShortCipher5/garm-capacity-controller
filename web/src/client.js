/** @typedef {{ signal?: AbortSignal }} ReadOptions */
/** @typedef {ReadOptions & { fetcher?: typeof globalThis.fetch }} FetchOptions */

import {validateFleetScopes} from "./fleet-scopes.js";
import {validateOverhead} from "./overhead.js";
import {validateDemandObserverStatus} from "./demand-observer-status.js";
import { mixHost, validateMixView } from "./runner-mix-client.js";
import {validateCollectionView,validateEnrollmentView} from "./native-setup-client.js";
import {validateNativeRetirementStatus} from "./native-retirement-status.js";
import {validateAllocatorPlan,AllocatorReadinessError} from "./allocator-plan.js";
import { validatePoolMappings } from "./broker-profiles-client.js";
import { validateAllocatorStatus } from "./allocator-status.js";
import { validateCapacityStates } from "./capacity-states.js";
import { validateBrokerView } from "./broker-policy-client.js";
import { validateOnboardingDiscovery, OnboardingResponseError } from "./onboarding-client.js";
import { validateGarm, validateDisabledPoolStageReview, validateRepositoryPreactivation, fetchRepositoryLifecycle } from "./garm-client.js";
import { repositoryCatalogEndpoint, repositoryCatalogID, readRepositoryCatalogBody } from "./repository-catalog-client.js";
import { validateProfilesList } from "./profiles-client.js";
import { validateUsageHistory } from "./usage-client.js";
import { validateFleetHistory } from "./fleet-observation-client.js";
import { ciHealthEndpoint, ciHealthFresh, readCIHealthBody, ciJobHandleHeader, ciRunHandleHeader, readCIJobDestinationBody, readCIRunDestinationBody, validCIJobHandle, validCIRunHandle, readCIHealthJSON } from "./ci-health-client.js";
import { ciSizingEndpoint, readCISizingBody, validateCISizingSnapshot } from "./ci-health-sizing-client.js";

// This client has no persistence and no configurable remote endpoint.
export const endpoint = "/admin/api/v1/overview";
export class SessionEnded extends Error {}
export function validateOverview(value) {
  if (value?.mode === "ci-health-only" && value.ci_health_available === true && Object.keys(value).length === 2) {
    return value;
  }
  const object = (v) => v && typeof v === "object" && !Array.isArray(v);
  const integer = (v) => Number.isSafeInteger(v) && v >= 0;
  const resources = (v) =>
    object(v) &&
    ["cpu_millis", "ram_mib", "runners"].every((k) => integer(v[k]));
  const allocation = (v) =>
    object(v) && resources(v.budget) && resources(v.allocated);
  const time = (v) => typeof v === "string" && Number.isFinite(Date.parse(v));
  const resourcesFull = (v) =>
    object(v) &&
    ["cpu_millis", "ram_mib", "disk_mib", "runners"].every((k) => integer(v[k]));
  const detected = (v) => v === undefined || resourcesFull(v);
  const metadata = (v) =>
    v === undefined ||
    (object(v) &&
      (v.label === undefined || string(v.label)) &&
      (v.notes === undefined || string(v.notes)) &&
      (v.eligible_groups === undefined || (Array.isArray(v.eligible_groups) && v.eligible_groups.every(string))));
  const cpuCap = (v) => v === undefined || integer(v);
  const bool = (v) => typeof v === "boolean";
  const string = (v) => typeof v === "string";
  const id = (v) => string(v) && v.trim().length > 0;
  const uniqueIDs = (items) => new Set(items.map((item) => item.id)).size === items.length;
  if (
    !object(value) ||
    value.mode !== "experimental-ledger" ||
    !bool(value.management_enabled) ||
    (Object.hasOwn(value, "fleet_console") && (!object(value.fleet_console) ||
      (Object.hasOwn(value.fleet_console, "commissioning_origin") && !string(value.fleet_console.commissioning_origin)))) ||
    (Object.hasOwn(value, "fleet_policy_generation") && (!integer(value.fleet_policy_generation) || value.fleet_policy_generation < 1)) ||
    (Object.hasOwn(value, "ci_health_available") && !bool(value.ci_health_available)) ||
    (Object.hasOwn(value, "repository_catalog_available") && !bool(value.repository_catalog_available)) ||
    (Object.hasOwn(value, "ci_health_sizing_available") && !bool(value.ci_health_sizing_available)) ||
    typeof value.policy_revision !== "string" ||
    !/^[0-9a-f]{64}$/.test(value.policy_revision) ||
    !bool(value.experimental_provisioning_enabled) ||
    !bool(value.admission_ready) ||
    (Object.hasOwn(value, "guarded_inventory_hold") && !["guarded_inventory_source_missing", "guarded_inventory_stock_incomplete", "guarded_inventory_physical_incomplete", "guarded_inventory_identity_mismatch"].includes(value.guarded_inventory_hold)) ||
    !integer(value.epoch) ||
    !integer(value.immutable_execution_plans) ||
    !integer(value.legacy_unplanned_reservations) ||
    !integer(value.legacy_source_preparations) ||
    !time(value.observed_at) ||
    !allocation(value.global) ||
    !Array.isArray(value.hosts) ||
    !value.hosts.every(
      (h) =>
        allocation(h) &&
        id(h.id) &&
        ["enabled", "draining", "disabled"].includes(h.mode) &&
        ["bound_observation", "legacy_scope_import_required", "unbound"].includes(h.backend_binding_status) &&
        (h.backend_binding_status === "bound_observation" || h.new_claims_paused === true) &&
        bool(h.last_observed_healthy) &&
        bool(h.observation_fresh) &&
        cpuCap(h.cpu_cap_millis) &&
        detected(h.detected) &&
        metadata(h.metadata) &&
        bool(h.new_claims_paused) &&
        (h.new_claims_paused || (h.mode === "enabled" && h.last_observed_healthy && h.observation_fresh && value.admission_ready && value.experimental_provisioning_enabled)) &&
        time(h.observed_at),
    ) ||
    !uniqueIDs(value.hosts) ||
    !Array.isArray(value.pools) ||
    !value.pools.every(
      (p) =>
        allocation(p) &&
        id(p.id) &&
        (p.hosts === null || (Array.isArray(p.hosts) && p.hosts.every(string))),
    ) ||
    !uniqueIDs(value.pools) ||
    !object(value.states) ||
    !Object.values(value.states).every(integer) ||
    !Array.isArray(value.events) ||
    !value.events.every(
      (e) =>
        object(e) &&
        integer(e.sequence) &&
        string(e.kind) &&
        time(e.at) &&
        (e.host === undefined || string(e.host)) &&
        (e.request_key === undefined || string(e.request_key)),
    )
  ) {
    throw new Error(
      "The server returned an unsupported overview. Disconnected.",
    );
  }
  if(value.non_pool_overhead!==undefined)validateOverhead(value.non_pool_overhead,value.global.allocated);
  return value;
}
export class ReadSession {
  #ciHealthRequest;
  #ciJobLinkRequest;
  #ciRunLinkRequest;
  #ciSizingRequest;
 #demandObserverRequest;
 #demandObserverGeneration=0;
 #enrollmentRequest;
 #enrollmentGeneration=0;
 #collectionRequest;
 #collectionGeneration=0;
  #planRequest;
 #planGeneration=0;
  #retirementRequest;
  #retirementGeneration=0;
  #allocatorRequest;
  #allocatorGeneration=0;
  #token = "";
  #generation = 0;
  #request;
  #overview;
  #sharedReads=new Map();
  #onboardingRequest;
  #onboardingGeneration=0;
  #entityRequest;
  #entityGeneration = 0;
  #repositoryPreactivationRequest;
  #disabledPoolStageRequest;
  #repositoryCatalogRequest;
  #repositoryCatalogAvailable = false;
  #remoteRequest;
  #remoteGeneration = 0;
  #capacityRequest;
  #capacityGeneration = 0;
  #mappingRequest;
  #mappingGeneration=0;
  #brokerRequest;
  #brokerGeneration = 0;
  #mixRequest;
  #mixGeneration = 0;
  #profileReads = new Map();
  #usageInFlight = new Set();
  constructor(fetcher = globalThis.fetch) {
    // Native browser fetch requires the Window/global receiver, not this
    // ReadSession instance. Preserve it even when invoked as this.fetcher().
    this.fetcher = fetcher.bind(globalThis);
  }
  disconnect() {
    this.#overview=undefined;
    for(const flight of this.#sharedReads.values())flight.controller.abort();
    this.#sharedReads.clear();
    this.#ciHealthRequest?.abort();
    this.#ciHealthRequest = undefined;
    this.#ciJobLinkRequest?.abort();
    this.#ciJobLinkRequest = undefined;
    this.#ciRunLinkRequest?.abort();
    this.#ciRunLinkRequest = undefined;
    this.#ciSizingRequest?.abort();
    this.#ciSizingRequest = undefined;
 this.#demandObserverGeneration++;this.#demandObserverRequest?.abort();this.#demandObserverRequest=undefined;
 this.#enrollmentGeneration++;this.#enrollmentRequest?.abort();this.#enrollmentRequest=undefined;
 this.#collectionGeneration++;this.#collectionRequest?.abort();this.#collectionRequest=undefined;
    this.#retirementGeneration++;this.#retirementRequest?.abort();this.#retirementRequest=undefined;
 this.#planGeneration++;this.#planRequest?.abort();this.#planRequest=undefined;
    this.#allocatorGeneration++; this.#allocatorRequest?.abort(); this.#allocatorRequest=undefined;
    this.#entityGeneration++;
    this.#entityRequest?.abort();
    this.#entityRequest = undefined;
    this.#onboardingGeneration++;
    this.#onboardingRequest?.abort();
    this.#onboardingRequest=undefined;
    this.#generation++;
    this.#repositoryPreactivationRequest?.abort();
    this.#repositoryPreactivationRequest = undefined;
    this.#disabledPoolStageRequest?.abort();
    this.#disabledPoolStageRequest = undefined;
    this.#resetRepositoryCatalog();
    this.#remoteGeneration++;
    this.#remoteRequest?.abort();
    this.#remoteRequest = undefined;
    this.#capacityGeneration++;
    this.#capacityRequest?.abort();
    this.#capacityRequest = undefined;
    this.#mappingGeneration++; this.#mappingRequest?.abort(); this.#mappingRequest=undefined;
    this.#brokerGeneration++;
    this.#brokerRequest?.abort();
    this.#brokerRequest = undefined;
    this.#mixGeneration++;
    this.#mixRequest?.abort();
    this.#mixRequest = undefined;
    for (const request of this.#profileReads.values()) request.abort();
    this.#profileReads.clear();
    for (const controller of this.#usageInFlight) controller.abort();
    this.#usageInFlight.clear();
    this.#token = "";
    this.#request?.abort();
    this.#request = undefined;
  }
  connect(token) {
    this.disconnect();
    if (!/^[0-9a-f]{64}$/.test(token))
      throw new Error(
        "Enter the 64-character lowercase hexadecimal read token.",
      );
    this.#token = token;
    return this.refresh();
  }
  async onboardingSnapshot() {
    if (!this.#token) throw new SessionEnded();
    this.#onboardingRequest?.abort();
    const generation = ++this.#onboardingGeneration;
    const controller = new AbortController(); this.#onboardingRequest = controller;
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await this.fetcher("/admin/api/v1/onboarding", { method: "GET", headers: { Authorization: `Bearer ${this.#token}`, Accept: "application/json" }, credentials: "omit", cache: "no-store", redirect: "error", signal: controller.signal });
      if (generation !== this.#onboardingGeneration) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      if (response.status === 401) { this.disconnect(); throw new SessionEnded("Read authorization ended. Reconnect to the admin service."); }
      if (!response.ok) throw new OnboardingResponseError("Onboarding preflight profiles are unavailable.");
      const result = validateOnboardingDiscovery(await response.json());
      if (generation !== this.#onboardingGeneration) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      return result;
    } catch (error) {
      if (generation !== this.#onboardingGeneration && !(error instanceof SessionEnded)) throw new SessionEnded();
      if (error instanceof SessionEnded || error instanceof OnboardingResponseError) throw error;
      throw new OnboardingResponseError("Onboarding preflight discovery failed. No server was enrolled.");
    } finally { clearTimeout(timeout); }
  }
  async entityInventorySnapshot(/** @type {ReadOptions} */ {signal} = {}) {
    if (!this.#token || signal?.aborted) throw new SessionEnded();
    this.#entityRequest?.abort();
    const generation = ++this.#entityGeneration;
    const controller = new AbortController(); this.#entityRequest = controller;
    const abort = () => controller.abort(); signal?.addEventListener("abort", abort, {once:true});
    const timeout = setTimeout(abort, 15000);
    try {
      const response = await this.fetcher("/admin/api/v1/garm", {method:"GET",headers:{Authorization:`Bearer ${this.#token}`,Accept:"application/json"},credentials:"omit",cache:"no-store",redirect:"error",signal:controller.signal});
      if (generation !== this.#entityGeneration || controller.signal.aborted) throw new SessionEnded();
      if (response.status === 401) { this.disconnect(); throw new SessionEnded("Read authorization ended. Reconnect to the admin service."); }
      if (!response.ok) throw new Error();
      const result = validateGarm(await response.json());
      if (generation !== this.#entityGeneration || controller.signal.aborted) throw new SessionEnded();
      return result;
    } catch(error) {
      if(error instanceof SessionEnded) throw error;
      throw new Error("Existing Garm scope observation unavailable.");
    } finally {clearTimeout(timeout);signal?.removeEventListener("abort",abort);}
  }
  async allocatorPlanSnapshot(/** @type {ReadOptions} */ {signal}={}) {
    if(!this.#token) throw new SessionEnded();
    this.#planRequest?.abort(); const generation=++this.#planGeneration;
    const controller=new AbortController();this.#planRequest=controller;
    const abort=()=>controller.abort();signal?.addEventListener('abort',abort,{once:true});if(signal?.aborted)abort();
    const timeout=setTimeout(abort,15000);
    try {
      const response=await this.fetcher('/admin/api/v1/allocator-plan',{method:'GET',headers:{Authorization:`Bearer ${this.#token}`,Accept:'application/json'},credentials:'omit',cache:'no-store',redirect:'error',signal:controller.signal});
      if(generation!==this.#planGeneration||controller.signal.aborted)throw new SessionEnded();
      if(response.status===401){this.disconnect();throw new SessionEnded('Read authorization ended. Reconnect to the admin service.');}
      if(!response.ok){
        if(response.status===503){
          let body=null;try{body=await response.json();}catch{}
          if(generation!==this.#planGeneration||controller.signal.aborted)throw new SessionEnded();
          throw new AllocatorReadinessError(body);
        }
        throw new Error('Allocation plan unavailable.');
      }
      const result=validateAllocatorPlan(await response.json());
      if(generation!==this.#planGeneration||controller.signal.aborted)throw new SessionEnded();
      return result;
    } finally {clearTimeout(timeout);signal?.removeEventListener('abort',abort);}
  }
  async nativeEnrollmentSnapshot(/** @type {ReadOptions} */ {signal}={}) {
    if(!this.#token) throw new SessionEnded();
    this.#enrollmentRequest?.abort(); const generation=++this.#enrollmentGeneration;
    const controller=new AbortController();this.#enrollmentRequest=controller;
    const abort=()=>controller.abort();signal?.addEventListener('abort',abort,{once:true});if(signal?.aborted)abort();
    const timeout=setTimeout(abort,15000);
    try {
      const response=await this.fetcher('/admin/api/v1/native-enrollment',{method:'GET',headers:{Authorization:`Bearer ${this.#token}`,Accept:'application/json'},credentials:'omit',cache:'no-store',redirect:'error',signal:controller.signal});
      if(generation!==this.#enrollmentGeneration||controller.signal.aborted)throw new SessionEnded();
      if(response.status===401){this.disconnect();throw new SessionEnded('Read authorization ended. Reconnect to the admin service.');}
      if(!response.ok)throw new Error('Native enrollment status unavailable.');
      const result=validateEnrollmentView(await response.json());
      if(generation!==this.#enrollmentGeneration||controller.signal.aborted)throw new SessionEnded();
      return result;
    } finally {clearTimeout(timeout);signal?.removeEventListener('abort',abort);}
  }
  async overheadRefreshSnapshot(/** @type {ReadOptions} */ {signal}={}) {
    if(!this.#token) throw new SessionEnded();
    this.#collectionRequest?.abort(); const generation=++this.#collectionGeneration;
    const controller=new AbortController();this.#collectionRequest=controller;
    const abort=()=>controller.abort();signal?.addEventListener('abort',abort,{once:true});if(signal?.aborted)abort();
    const timeout=setTimeout(abort,15000);
    try {
      const response=await this.fetcher('/admin/api/v1/overhead-refresh',{method:'GET',headers:{Authorization:`Bearer ${this.#token}`,Accept:'application/json'},credentials:'omit',cache:'no-store',redirect:'error',signal:controller.signal});
      if(generation!==this.#collectionGeneration||controller.signal.aborted)throw new SessionEnded();
      if(response.status===401){this.disconnect();throw new SessionEnded('Read authorization ended. Reconnect to the admin service.');}
      if(!response.ok)throw new Error('Collection status unavailable.');
      const result=validateCollectionView(await response.json());
      if(generation!==this.#collectionGeneration||controller.signal.aborted)throw new SessionEnded();
      return result;
    } finally {clearTimeout(timeout);signal?.removeEventListener('abort',abort);}
  }
  async demandObserverStatusSnapshot(/** @type {ReadOptions} */ {signal}={}) {
    if(!this.#token) throw new SessionEnded();
    this.#demandObserverRequest?.abort(); const generation=++this.#demandObserverGeneration;
    const controller=new AbortController();this.#demandObserverRequest=controller;
    const abort=()=>controller.abort();signal?.addEventListener('abort',abort,{once:true});if(signal?.aborted)abort();
    const timeout=setTimeout(abort,15000);
    try {
      const response=await this.fetcher('/admin/api/v1/demand-observer-status',{method:'GET',headers:{Authorization:`Bearer ${this.#token}`,Accept:'application/json'},credentials:'omit',cache:'no-store',redirect:'error',signal:controller.signal});
      if(generation!==this.#demandObserverGeneration||controller.signal.aborted)throw new SessionEnded();
      if(response.status===401){this.disconnect();throw new SessionEnded('Read authorization ended. Reconnect to the admin service.');}
      if(!response.ok)throw new Error('Demand observer status unavailable.');
      const result=validateDemandObserverStatus(await response.json());
      if(generation!==this.#demandObserverGeneration||controller.signal.aborted)throw new SessionEnded();
      return result;
    } finally {clearTimeout(timeout);signal?.removeEventListener('abort',abort);}
  }
  async ciHealthSnapshot(/** @type {ReadOptions} */ {signal} = {}) {
    if (!this.#token || signal?.aborted) throw new SessionEnded();
    this.#ciHealthRequest?.abort();
    this.#ciJobLinkRequest?.abort();
    const controller = new AbortController();
    this.#ciHealthRequest = controller;
    const abort = () => controller.abort();
    signal?.addEventListener("abort", abort, {once: true});
    const timeout = setTimeout(abort, 15000);
    const active = () => {
      if (this.#ciHealthRequest !== controller || controller.signal.aborted) throw new SessionEnded();
    };
    try {
      const response = await this.fetcher(ciHealthEndpoint, {
        method: "GET",
        headers: {Authorization: `Bearer ${this.#token}`, Accept: "application/json", "X-GARM-CI-Usage": "leased-v1", "X-GARM-CI-Retained-Usage": "leased-v1", "X-GARM-CI-Recorded-Results": "leased-v1", "X-GARM-CI-Partial-Assignments": "leased-v1", "X-GARM-CI-Timeline": "leased-v1"},
        credentials: "omit", cache: "no-store", redirect: "error", signal: controller.signal,
      });
      active();
      if (response.status === 401) {
        this.disconnect();
        throw new SessionEnded("Read authorization ended. Reconnect to the admin service.");
      }
      if (response.status === 404) return null;
      if (!response.ok) throw new Error("CI Health response unavailable.");
      const result = await readCIHealthBody(response, controller.signal);
      active();
      return ciHealthFresh(result, Date.now()) || result.state === "unavailable" ? result : null;
    } catch (error) {
      if (error instanceof SessionEnded) throw error;
      active();
      throw new Error("CI Health response unavailable.");
    } finally {
      clearTimeout(timeout);
      signal?.removeEventListener("abort", abort);
      if (this.#ciHealthRequest === controller) this.#ciHealthRequest = undefined;
    }
  }
  async ciHealthSizingSnapshot(/** @type {ReadOptions} */ {signal} = {}) {
    if (!this.#token || signal?.aborted) throw new SessionEnded();
    this.#ciSizingRequest?.abort();
    const controller = new AbortController();
    this.#ciSizingRequest = controller;
    const abort = () => controller.abort();
    signal?.addEventListener("abort", abort, {once: true});
    const timeout = setTimeout(abort, 15000);
    const active = () => {
      if (this.#ciSizingRequest !== controller || controller.signal.aborted) throw new SessionEnded();
    };
    try {
      const response = await this.fetcher(ciSizingEndpoint, {
        method: "GET",
        headers: {Authorization: `Bearer ${this.#token}`, Accept: "application/json"},
        credentials: "omit", cache: "no-store", redirect: "error", signal: controller.signal,
      });
      active();
      if (response.status === 401) {
        this.disconnect();
        throw new SessionEnded("Read authorization ended. Reconnect to the admin service.");
      }
      if (response.status === 404) return null;
      if (!response.ok) throw new Error("CI sizing response unavailable.");
      const result = await readCISizingBody(response, controller.signal);
      active();
      return ciHealthFresh(result, Date.now()) || result.state === "unavailable" ? result : null;
    } catch (error) {
      if (error instanceof SessionEnded) throw error;
      active();
      throw new Error("CI sizing response unavailable.");
    } finally {
      clearTimeout(timeout);
      signal?.removeEventListener("abort", abort);
      if (this.#ciSizingRequest === controller) this.#ciSizingRequest = undefined;
    }
  }
  async ciHealthJobDestination(selection, /** @type {ReadOptions} */ {signal} = {}) {
    if (!this.#token || signal?.aborted) throw new SessionEnded();
    if (!validCIJobHandle(selection?.handle)) return null;
    this.#ciJobLinkRequest?.abort();
    const controller = new AbortController();
    this.#ciJobLinkRequest = controller;
    const abort = () => controller.abort();
    signal?.addEventListener("abort", abort, {once: true});
    const timeout = setTimeout(abort, 15000);
    const active = () => {
      if (this.#ciJobLinkRequest !== controller || controller.signal.aborted) throw new SessionEnded();
    };
    try {
      const response = await this.fetcher(ciHealthEndpoint, {
        method: "GET",
        headers: {Authorization: `Bearer ${this.#token}`, Accept: "application/json", [ciJobHandleHeader]: selection.handle},
        credentials: "omit", cache: "no-store", redirect: "error", signal: controller.signal,
      });
      active();
      if (response.status === 401) {
        this.disconnect();
        throw new SessionEnded("Read authorization ended. Reconnect to the admin service.");
      }
      if (!response.ok) return null;
      const href = await readCIJobDestinationBody(response, controller.signal, selection);
      active();
      return href;
    } catch (error) {
      if (error instanceof SessionEnded) throw error;
      active();
      return null;
    } finally {
      clearTimeout(timeout);
      signal?.removeEventListener("abort", abort);
      if (this.#ciJobLinkRequest === controller) this.#ciJobLinkRequest = undefined;
    }
  }
  async ciHealthRunDestination(selection, /** @type {ReadOptions} */ {signal} = {}) {
    if (!this.#token || signal?.aborted) throw new SessionEnded();
    if (!validCIRunHandle(selection?.handle)) return null;
    this.#ciRunLinkRequest?.abort();
    const controller = new AbortController();
    this.#ciRunLinkRequest = controller;
    const abort = () => controller.abort();
    signal?.addEventListener("abort", abort, {once: true});
    const timeout = setTimeout(abort, 15000);
    const active = () => {
      if (this.#ciRunLinkRequest !== controller || controller.signal.aborted) throw new SessionEnded();
    };
    try {
      const response = await this.fetcher(ciHealthEndpoint, {
        method: "GET",
        headers: {Authorization: `Bearer ${this.#token}`, Accept: "application/json", [ciRunHandleHeader]: selection.handle},
        credentials: "omit", cache: "no-store", redirect: "error", signal: controller.signal,
      });
      active();
      if (response.status === 401) {
        this.disconnect();
        throw new SessionEnded("Read authorization ended. Reconnect to the admin service.");
      }
      if (!response.ok) return null;
      const href = await readCIRunDestinationBody(response, controller.signal, selection);
      active();
      return href;
    } catch (error) {
      if (error instanceof SessionEnded) throw error;
      active();
      return null;
    } finally {
      clearTimeout(timeout);
      signal?.removeEventListener("abort", abort);
      if (this.#ciRunLinkRequest === controller) this.#ciRunLinkRequest = undefined;
    }
  }
  async allocatorStatusSnapshot(/** @type {ReadOptions} */ {signal}={}) {
    if(!this.#token) throw new SessionEnded();
    this.#allocatorRequest?.abort(); const generation=++this.#allocatorGeneration;
    const controller=new AbortController();this.#allocatorRequest=controller;
    const abort=()=>controller.abort();signal?.addEventListener('abort',abort,{once:true});if(signal?.aborted)abort();
    const timeout=setTimeout(abort,15000);
    try {
      const response=await this.fetcher('/admin/api/v1/allocator-status',{method:'GET',headers:{Authorization:`Bearer ${this.#token}`,Accept:'application/json'},credentials:'omit',cache:'no-store',redirect:'error',signal:controller.signal});
      if(generation!==this.#allocatorGeneration||controller.signal.aborted)throw new SessionEnded();
      if(response.status===401){this.disconnect();throw new SessionEnded('Read authorization ended. Reconnect to the admin service.');}
      if(!response.ok)throw new Error('Allocator status unavailable.');
      const result=validateAllocatorStatus(await response.json());
      if(generation!==this.#allocatorGeneration||controller.signal.aborted)throw new SessionEnded();
      return result;
    } finally {clearTimeout(timeout);signal?.removeEventListener('abort',abort);}
  }
  async nativeRetirementStatusSnapshot(/** @type {ReadOptions} */ {signal}={}) {
    if(!this.#token) throw new SessionEnded();
    this.#retirementRequest?.abort(); const generation=++this.#retirementGeneration;
    const controller=new AbortController();this.#retirementRequest=controller;
    const abort=()=>controller.abort();signal?.addEventListener('abort',abort,{once:true});if(signal?.aborted)abort();
    const timeout=setTimeout(abort,15000);
    try {
      const response=await this.fetcher('/admin/api/v1/native-retirement-status',{method:'GET',headers:{Authorization:`Bearer ${this.#token}`,Accept:'application/json'},credentials:'omit',cache:'no-store',redirect:'error',signal:controller.signal});
      if(generation!==this.#retirementGeneration||controller.signal.aborted)throw new SessionEnded();
      if(response.status===401){this.disconnect();throw new SessionEnded('Read authorization ended. Reconnect to the admin service.');}
      if(!response.ok)throw new Error('Native retirement status unavailable.');
      const result=validateNativeRetirementStatus(await response.json());
      if(generation!==this.#retirementGeneration||controller.signal.aborted)throw new SessionEnded();
      return result;
    } finally {clearTimeout(timeout);signal?.removeEventListener('abort',abort);}
  }
  async repositoryPreactivationSnapshot(/** @type {ReadOptions} */ {signal} = {}) {
    if (!this.#token || signal?.aborted) throw new SessionEnded();
    this.#repositoryPreactivationRequest?.abort();
    const controller = new AbortController();
    this.#repositoryPreactivationRequest = controller;
    const generation = this.#generation;
    const abort = () => controller.abort();
    signal?.addEventListener("abort", abort, {once:true});
    const timeout = setTimeout(abort, 10000);
    const check = () => {
      if (generation !== this.#generation || this.#repositoryPreactivationRequest !== controller) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Repository preactivation review expired.");
    };
    try {
      const response = await this.fetcher("/admin/api/v1/garm/repository-preactivation-review", {
        method:"GET", headers:{Authorization:`Bearer ${this.#token}`, Accept:"application/json"},
        credentials:"omit", cache:"no-store", redirect:"error", signal:controller.signal,
      });
      check();
      if (response.status === 401) { this.disconnect(); throw new SessionEnded("Read authorization ended. Reconnect to the admin service."); }
      if (!response.ok) throw new Error();
      const result = validateRepositoryPreactivation(await response.json());
      check();
      return result;
    } catch (error) {
      if (error instanceof SessionEnded) throw error;
      if (generation !== this.#generation || this.#repositoryPreactivationRequest !== controller) throw new SessionEnded();
      throw new Error("Repository preactivation review unavailable. No changes were made.");
    } finally {
      clearTimeout(timeout);
      signal?.removeEventListener("abort", abort);
      if (this.#repositoryPreactivationRequest === controller) this.#repositoryPreactivationRequest = undefined;
    }
  }
  async fleetScopes(/** @type {ReadOptions} */ {signal}={}) {
    if (!this.#token || signal?.aborted) throw new SessionEnded();
    const generation=this.#generation;
    const response=await this.fetcher("/admin/api/v1/fleet-scopes", {method:"GET",mode:"same-origin",credentials:"omit",
      headers:{Authorization:`Bearer ${this.#token}`,Accept:"application/json"},cache:"no-store",redirect:"error",signal});
    if (generation!==this.#generation || signal?.aborted) throw new SessionEnded();
    if (response.status===401) {this.disconnect();throw new SessionEnded("Read authorization ended. Reconnect to the admin service.");}
    if (!response.ok) throw new Error("Commissioned pools unavailable. Refresh the writer scope review.");
    const result=validateFleetScopes(await response.json());
    if (generation!==this.#generation || signal?.aborted) throw new SessionEnded();
    return result;
  }
  async hostLifecycle(hostID, /** @type {ReadOptions} */ { signal } = {}) {
    if (!this.#token || signal?.aborted) throw new SessionEnded();
    const generation = this.#generation;
    try {
      const view = await fetchHostLifecycle(this.#token, hostID, { signal, fetcher: this.fetcher });
      if (generation !== this.#generation || signal?.aborted) throw new SessionEnded();
      if (view?.host_id !== hostID || typeof view.policy_revision !== "string" ||
          !Array.isArray(view.activation_blockers) || !Array.isArray(view.decommission_blockers)) {
        throw new Error("Unexpected server lifecycle response.");
      }
      return view;
    } catch (error) {
      if (generation !== this.#generation || signal?.aborted) throw new SessionEnded();
      if (error instanceof SessionEnded) this.disconnect();
      throw error;
    }
  }
  async repositoryLifecycle(repositoryID, /** @type {ReadOptions & {poolRecipeID?: string}} */ { signal, poolRecipeID } = {}) {
    if (!this.#token || signal?.aborted) throw new SessionEnded();
    const generation = this.#generation;
    try {
      const view = await fetchRepositoryLifecycle(this.#token, repositoryID, { signal, poolRecipeID, fetcher: this.fetcher });
      if (generation !== this.#generation || signal?.aborted) throw new SessionEnded();
      if (view?.repository_id !== repositoryID || !Number.isSafeInteger(view.policy_revision) ||
          !Array.isArray(view.unlink_blockers)) {
        throw new Error("Unexpected repository lifecycle response.");
      }
      return view;
    } catch (error) {
      if (generation !== this.#generation || signal?.aborted) throw new SessionEnded();
      throw error;
    }
  }
  async scalingSummary(/** @type {ReadOptions} */ { signal } = {}) {
    if (!this.#token || signal?.aborted) throw new SessionEnded();
    const generation = this.#generation;
    try {
      const response = await this.fetcher("/admin/api/v1/scaling-summary", {
        method: "GET",
        headers: { Authorization: `Bearer ${this.#token}`, Accept: "application/json" },
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        signal,
      });
      if (generation !== this.#generation || signal?.aborted) throw new SessionEnded();
      if (response.status === 401) throw new SessionEnded("Read authorization ended. Reconnect to the admin service.");
      if (!response.ok) throw new Error("Scaling and limit summary is unavailable.");
      const view = await response.json();
      if (generation !== this.#generation || signal?.aborted) throw new SessionEnded();
      return view;
    } catch (error) {
      if (generation !== this.#generation || signal?.aborted) throw new SessionEnded();
      if (error instanceof SessionEnded) this.disconnect();
      throw error;
    }
  }
  async disabledPoolStageSnapshot(/** @type {ReadOptions} */ {signal} = {}) {
    if (!this.#token || signal?.aborted) throw new SessionEnded();
    this.#disabledPoolStageRequest?.abort();
    const controller = new AbortController();
    this.#disabledPoolStageRequest = controller;
    const generation = this.#generation;
    const abort = () => controller.abort();
    signal?.addEventListener("abort", abort, {once:true});
    const timeout = setTimeout(abort, 10000);
    const check = () => {
      if (generation !== this.#generation || this.#disabledPoolStageRequest !== controller) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Disabled-pool stage review expired.");
    };
    try {
      const response = await this.fetcher("/admin/api/v1/garm/disabled-pool-stage-review", {
        method:"GET", headers:{Authorization:`Bearer ${this.#token}`, Accept:"application/json"},
        credentials:"omit", cache:"no-store", redirect:"error", signal:controller.signal,
      });
      check();
      if (response.status === 401) { this.disconnect(); throw new SessionEnded("Read authorization ended. Reconnect to the admin service."); }
      if (!response.ok) throw new Error();
      const result = validateDisabledPoolStageReview(await response.json());
      check();
      return result;
    } catch (error) {
      if (error instanceof SessionEnded) throw error;
      if (generation !== this.#generation || this.#disabledPoolStageRequest !== controller) throw new SessionEnded();
      throw new Error("Disabled-pool stage review unavailable. No changes were made.");
    } finally {
      clearTimeout(timeout);
      signal?.removeEventListener("abort", abort);
      if (this.#disabledPoolStageRequest === controller) this.#disabledPoolStageRequest = undefined;
    }
  }
  #resetRepositoryCatalog() {
    this.#repositoryCatalogAvailable = false;
    this.#repositoryCatalogRequest?.abort();
    this.#repositoryCatalogRequest = undefined;
  }

  async repositoryCatalogSnapshot(/** @type {ReadOptions & {id?: string}} */ {id, signal} = {}) {
    if (!this.#token || !this.#repositoryCatalogAvailable) throw new SessionEnded();
    if ((id !== undefined && !repositoryCatalogID(id)) || signal?.aborted) throw new Error("Repository catalog unavailable.");
    this.#repositoryCatalogRequest?.abort();
    const controller = new AbortController();
    const generation = this.#generation;
    this.#repositoryCatalogRequest = controller;
    const abort = () => controller.abort();
    signal?.addEventListener("abort", abort, {once: true});
    const timeout = setTimeout(abort, 14000);
    const current = () => this.#repositoryCatalogAvailable && generation === this.#generation && this.#repositoryCatalogRequest === controller;
    const check = () => {
      if (!current()) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error();
    };
    try {
      const suffix = id === undefined ? "" : "/" + id;
      const response = await this.fetcher(repositoryCatalogEndpoint + suffix, {
        method: "GET",
        headers: {Authorization: `Bearer ${this.#token}`, Accept: "application/json"},
        credentials: "omit", cache: "no-store", redirect: "error", signal: controller.signal,
      });
      check();
      if (response.status === 401) {
        this.disconnect();
        throw new SessionEnded("Read authorization ended. Reconnect to the admin service.");
      }
      if (!response.ok) throw new Error();
      const result = await readRepositoryCatalogBody(response, controller.signal, id);
      check();
      return result;
    } catch (error) {
      if (error instanceof SessionEnded) throw error;
      if (!current()) throw new SessionEnded();
      throw new Error("Repository catalog unavailable. No changes were made.");
    } finally {
      clearTimeout(timeout);
      signal?.removeEventListener("abort", abort);
      if (this.#repositoryCatalogRequest === controller) this.#repositoryCatalogRequest = undefined;
    }
  }
  async garmSnapshot() {
    if (!this.#token) throw new SessionEnded();
    this.#remoteRequest?.abort();
    const generation = ++this.#remoteGeneration;
    const controller = new AbortController(); this.#remoteRequest = controller;
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await this.fetcher("/admin/api/v1/garm", { method: "GET", headers: { Authorization: `Bearer ${this.#token}`, Accept: "application/json" }, credentials: "omit", cache: "no-store", redirect: "error", signal: controller.signal });
      if (generation !== this.#remoteGeneration) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      if (response.status === 401) { this.disconnect(); throw new SessionEnded("Read authorization ended. Reconnect to the admin service."); }
      if (!response.ok) throw new Error("Garm settings are unavailable. No settings were changed by this read.");
      const result = validateGarm(await response.json());
      if (generation !== this.#remoteGeneration) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      return result;
    } catch (error) {
      if (generation !== this.#remoteGeneration && !(error instanceof SessionEnded)) throw new SessionEnded();
      if (error instanceof SessionEnded || error.message?.includes("Garm")) throw error;
      throw new Error("Garm settings could not be read. Refresh before editing.");
    } finally { clearTimeout(timeout); }
  }
  async runnerMixSnapshot(host) {
    mixHost(host);
    if (!this.#token) throw new SessionEnded();
    this.#mixRequest?.abort();
    const generation = ++this.#mixGeneration;
    const controller = new AbortController(); this.#mixRequest = controller;
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await this.fetcher(`/admin/api/v1/runner-mix/${encodeURIComponent(host)}`, { method: "GET", headers: { Authorization: `Bearer ${this.#token}`, Accept: "application/json" }, credentials: "omit", cache: "no-store", redirect: "error", signal: controller.signal });
      if (generation !== this.#mixGeneration) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      if (response.status === 401) { this.disconnect(); throw new SessionEnded("Read authorization ended. Reconnect to the admin service."); }
      if (!response.ok) throw new Error("Saved runner mix are unavailable. No saved configuration was rendered.");
      const result = validateMixView(await response.json(), host);
      if (generation !== this.#mixGeneration) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      return result;
    } catch (error) {
      if (generation !== this.#mixGeneration && !(error instanceof SessionEnded)) throw new SessionEnded();
      if (error instanceof SessionEnded) throw error;
      throw new Error("Saved runner mix could not be read. Refresh before reviewing desired sizes.");
    } finally { clearTimeout(timeout); }
  }
  async profilesSnapshot({ reader = "profiles" } = {}) {
    if (!this.#token) throw new SessionEnded();
    // Mounting the profile editor must not cancel an in-flight mapping review.
    const panel = reader === "mapping" || reader === "expansion" ? reader : "profiles";
    this.#profileReads.get(panel)?.abort();
    const controller = new AbortController();
    this.#profileReads.set(panel, controller);
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await this.fetcher("/admin/api/v1/profiles", { method: "GET", headers: { Authorization: `Bearer ${this.#token}`, Accept: "application/json" }, credentials: "omit", cache: "no-store", redirect: "error", signal: controller.signal });
      if (this.#profileReads.get(panel) !== controller) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      if (response.status === 401) { this.disconnect(); throw new SessionEnded("Read authorization ended. Reconnect to the admin service."); }
      if (!response.ok) throw new Error("Runner-size profiles are unavailable. No fit estimates were rendered.");
      const result = validateProfilesList(await response.json());
      if (this.#profileReads.get(panel) !== controller) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      return result;
    } catch (error) {
      if (this.#profileReads.get(panel) !== controller && !(error instanceof SessionEnded)) throw new SessionEnded();
      if (error instanceof SessionEnded) throw error;
      throw new Error("Runner-size profiles could not be read. Refresh before reviewing fits.");
    } finally {
      clearTimeout(timeout);
      if (this.#profileReads.get(panel) === controller) this.#profileReads.delete(panel);
    }
  }
  async poolMappingsSnapshot() {
    if (!this.#token) throw new SessionEnded();
    this.#mappingRequest?.abort();
    const generation = ++this.#mappingGeneration;
    const controller = new AbortController(); this.#mappingRequest = controller;
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await this.fetcher("/admin/api/v1/broker-profiles", { method: "GET", headers: { Authorization: `Bearer ${this.#token}`, Accept: "application/json" }, credentials: "omit", cache: "no-store", redirect: "error", signal: controller.signal });
      if (generation !== this.#mappingGeneration) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      if (response.status === 401) { this.disconnect(); throw new SessionEnded("Read authorization ended. Reconnect to the admin service."); }
      if (!response.ok) throw new Error("Pool mappings are unavailable. No policy was rendered.");
      const result = validatePoolMappings(await response.json());
      if (generation !== this.#mappingGeneration) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      return result;
    } catch (error) {
      if (generation !== this.#mappingGeneration && !(error instanceof SessionEnded)) throw new SessionEnded();
      if (error instanceof SessionEnded) throw error;
      throw new Error("Pool mappings could not be read. Refresh before editing policy.");
    } finally { clearTimeout(timeout); }
  }
  async brokerPolicySnapshot() {
    if (!this.#token) throw new SessionEnded();
    this.#brokerRequest?.abort();
    const generation = ++this.#brokerGeneration;
    const controller = new AbortController(); this.#brokerRequest = controller;
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await this.fetcher("/admin/api/v1/broker-policy", { method: "GET", headers: { Authorization: `Bearer ${this.#token}`, Accept: "application/json" }, credentials: "omit", cache: "no-store", redirect: "error", signal: controller.signal });
      if (generation !== this.#brokerGeneration) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      if (response.status === 401) { this.disconnect(); throw new SessionEnded("Read authorization ended. Reconnect to the admin service."); }
      if (!response.ok) throw new Error("Advisory policies are unavailable. No policy was rendered.");
      const result = validateBrokerView(await response.json());
      if (generation !== this.#brokerGeneration) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      return result;
    } catch (error) {
      if (generation !== this.#brokerGeneration && !(error instanceof SessionEnded)) throw new SessionEnded();
      if (error instanceof SessionEnded) throw error;
      throw new Error("Advisory policies could not be read. Refresh before editing policy.");
    } finally { clearTimeout(timeout); }
  }
  async capacityStatesSnapshot() {
    if (!this.#token) throw new SessionEnded();
    this.#capacityRequest?.abort();
    const generation = ++this.#capacityGeneration;
    const controller = new AbortController(); this.#capacityRequest = controller;
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await this.fetcher("/admin/api/v1/capacity-states", { method: "GET", headers: { Authorization: `Bearer ${this.#token}`, Accept: "application/json" }, credentials: "omit", cache: "no-store", redirect: "error", signal: controller.signal });
      if (generation !== this.#capacityGeneration) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      if (response.status === 401) { this.disconnect(); throw new SessionEnded("Read authorization ended. Reconnect to the admin service."); }
      if (!response.ok) throw new Error("Charged capacity is unavailable.");
      const result = validateCapacityStates(await response.json());
      if (generation !== this.#capacityGeneration) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      return result;
    } catch (error) {
      if (generation !== this.#capacityGeneration && !(error instanceof SessionEnded)) throw new SessionEnded();
      if (error instanceof SessionEnded) throw error;
      throw new Error("Charged capacity could not be read. Refresh to retry.");
    } finally { clearTimeout(timeout); }
  }
  usageHistory(host, options) {
    return this.#hostHistory("usage", validateUsageHistory, host, options);
  }
  report(route, params, options) {
    if (!["search","capabilities","playback","host-forecasts","database-health","readiness","backups","workers","outstanding","timeline","certificate-health","reports","forecasts","queue-targets"].includes(route)) throw new Error("Unknown report.");
    return this.#hostHistory(route, body => body, "", {signal:options.signal}, new URLSearchParams(params));
  }
  observations(params, options) {
    const query = new URLSearchParams(params);
    return this.#hostHistory("observations", body => {
      if(!Array.isArray(body?.events)||body.events.length>256||!Number.isFinite(Date.parse(body.as_of))||
        body.events.some(e=>!Number.isSafeInteger(e?.sequence)||typeof e.synthetic!=="boolean"||String(e.synthetic)!==params.synthetic||
          typeof e.kind!=="string"||typeof e.source!=="string"||!Number.isFinite(Date.parse(e.occurred_at))||
          !Number.isFinite(Date.parse(e.observed_at))||e.decision&&!Array.isArray(e.decision.candidates)))throw Error();
      return body;
    }, "", {signal:options.signal}, query);
  }
  fleetHistory(host, options) {
    return this.#hostHistory("server-observations", validateFleetHistory, host, options);
  }
  async #hostHistory(route, validate, host, /** @type {ReadOptions & {since?: Date|string, until?: Date|string, limit?: number, order?: string}} */ { since, until, limit, order, signal } = {}, query = new URLSearchParams()) {
    if (!this.#token || signal?.aborted) throw new SessionEnded();
    // Coalesce only identical GETs in this session. The last subscriber
    // owns transport cancellation. Each caller retains an independent lease.
    const key=JSON.stringify([route,host,since,until,limit,order,query.toString()]);
    let flight=this.#sharedReads.get(key);
    if(!flight || flight.controller.signal.aborted){
      const controller=new AbortController();
      const promise=this.#readHistory(route,validate,host,{since,until,limit,order,signal:controller.signal},query);
      flight={controller,promise,consumers:0};
      this.#sharedReads.set(key,flight);
      const finish=()=>{if(this.#sharedReads.get(key)===flight)this.#sharedReads.delete(key);};
      promise.then(finish,finish);
    }
    flight.consumers++;
    let released=false;
    const release=()=>{
      if(released)return;
      released=true;
      if(!--flight.consumers)flight.controller.abort();
    };
    let stop;
    try {
      const cancelled=new Promise((_,reject)=>{
        stop=()=>{release();reject(new SessionEnded());};
        if(signal?.aborted)stop();
        else signal?.addEventListener("abort",stop,{once:true});
      });
      const result=await Promise.race([flight.promise,cancelled]);
      if(signal?.aborted||flight.controller.signal.aborted)throw new SessionEnded();
      return structuredClone(result);
    } finally {
      signal?.removeEventListener("abort",stop);
      release();
    }
  }
  async #readHistory(route,validate,host,{since,until,limit,order,signal},query){
    // Concurrent calls are independent: every host card owns its request.
    // A shared single-flight abort here would strand every card but the last
    // on 'Loading…', and a shared generation guard would turn concurrent
    // reads into fake session-ended errors.
    const controller = new AbortController();
    this.#usageInFlight.add(controller);
    const abort = () => controller.abort(); signal?.addEventListener("abort", abort, { once: true });
    let deadlineExpired = false;
    const timeout = setTimeout(() => {
      if (controller.signal.aborted) return;
      deadlineExpired = true;
      abort();
    }, 15000);
    if (since !== undefined) query.set("since", since instanceof Date ? since.toISOString() : String(since));
    if (until !== undefined) query.set("until", until instanceof Date ? until.toISOString() : String(until));
    if (limit !== undefined) query.set("limit", String(limit));
    if (order !== undefined) query.set("order", order);
    const suffix = query.size ? `?${query}` : "";
    try {
      const response = await this.fetcher(`/admin/api/v1/${route}${!host?"":"/"+encodeURIComponent(host)}${suffix}`, { method: "GET", headers: { Authorization: `Bearer ${this.#token}`, Accept: "application/json" }, credentials: "omit", cache: "no-store", redirect: "error", signal: controller.signal });
      if (controller.signal.aborted) throw new SessionEnded();
      if (response.status === 401) { this.disconnect(); throw new SessionEnded("Read authorization ended. Reconnect to the admin service."); }
      if (response.status === 409 && !host) throw new ReportChanged();
      if (!response.ok) throw new Error("Usage history is unavailable. No automatic retry was made.");
      const body = await response.json();
      if (controller.signal.aborted) throw new SessionEnded();
      return validate(body, host);
    } catch (error) {
      // A local deadline is visible to this card, not a lost session. An
      // intervening disconnect or caller cancellation still fences late work.
      if (deadlineExpired && !signal?.aborted && this.#usageInFlight.has(controller)) {
        throw new Error("Usage history read timed out. Refresh to retry.");
      }
      if (error instanceof SessionEnded || error instanceof ReportChanged) throw error;
      if (controller.signal.aborted) throw new SessionEnded();
      throw new Error("Usage history could not be read. Refresh before reviewing measured utilization.");
    } finally { clearTimeout(timeout); signal?.removeEventListener("abort", abort); this.#usageInFlight.delete(controller); }
  }
  async refresh(signal = undefined) {
    if (!this.#token || signal?.aborted) throw new SessionEnded();
    // Background reads must leave independent panels and pending reads
    // intact. A manual refresh still supersedes earlier reads.
    if (!signal) this.#resetRepositoryCatalog();
    this.#request?.abort();
    const cached=this.#overview;
    const generation = signal ? this.#generation : ++this.#generation;
    const controller = new AbortController();
    this.#request = controller;
    const cancel = () => controller.abort();
    signal?.addEventListener("abort", cancel, {once:true});
    const timeout = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await this.fetcher(endpoint, {
        method: "GET",
        headers: {
          ...(cached?.etag ? {"If-None-Match":cached.etag} : {}),
          Authorization: `Bearer ${this.#token}`,
          Accept: "application/json",
        },
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        signal: controller.signal,
      });
      if (generation !== this.#generation || this.#request !== controller) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      if (response.status === 401)
        throw new Error(
          "Read token rejected or expired. Reconnect with a valid token.",
        );
      const scope=response.headers?.get?.("X-Overview-Scope");
      const etag=response.headers?.get?.("ETag");
      const at=response.headers?.get?.("X-Overview-At");
      if(cached && cached.scope!==scope)throw Error("Observation authority changed. Disconnected. Reconnect to reload this fleet.");
      const unchanged=response.status===304;
      if(unchanged && (!cached?.etag||etag!==cached.etag||!scope||!Number.isFinite(Date.parse(at))||
        Date.parse(at)<Date.parse(cached.data.observed_at)))throw Error("Snapshot continuity lost. Disconnected.");
      if (!response.ok && !unchanged)
        throw new Error(
          "The admin overview is unavailable. Disconnected; try reconnecting.",
        );
      const data = validateOverview(unchanged ? {...structuredClone(cached.data),observed_at:at} : await response.json());
      if (generation !== this.#generation || this.#request !== controller) throw new SessionEnded();
      if (controller.signal.aborted) throw new Error("Read observation expired.");
      if(cached && (data.mode!==cached.data.mode || Date.parse(data.observed_at)<Date.parse(cached.data.observed_at)))throw Error("View changed. Disconnected.");
      if(cached && (cached.data.policy_revision!==data.policy_revision || cached.data.epoch!==data.epoch ||
          cached.data.fleet_policy_generation!==data.fleet_policy_generation ||
          cached.data.observations_available!==data.observations_available ||
          cached.data.ci_health_sizing_available!==data.ci_health_sizing_available ||
          cached.data.ci_health_available!==data.ci_health_available)){
        for(const flight of this.#sharedReads.values())flight.controller.abort();
        this.#sharedReads.clear();
      }
      this.#overview=scope && etag ? {scope,etag,data:unchanged?{...cached.data,observed_at:at}:structuredClone(data)} : undefined;
      if (signal && data.repository_catalog_available !== true) this.#resetRepositoryCatalog();
      this.#repositoryCatalogAvailable = data.repository_catalog_available === true;
      return data;
    } catch (error) {
      if (generation !== this.#generation || this.#request !== controller) throw new SessionEnded();
      if (signal?.aborted) throw new SessionEnded();
      this.disconnect();
      if (error instanceof SessionEnded) throw error;
      if (
        error.message?.includes("Disconnected") ||
        error.message?.includes("token rejected")
      )
        throw error;
      throw new Error(
        "The admin connection failed. Disconnected; check the service and reconnect.",
      );
    } finally {
      signal?.removeEventListener("abort", cancel);
      clearTimeout(timeout);
    }
  }
}

// One reviewed action only: no credential persistence, automatic retries,
// cookies, redirects, query tokens or configurable remote endpoint.
export async function applyPolicyChange(token, change, /** @type {FetchOptions} */ { signal, fetcher = globalThis.fetch } = {}) {
  if (!/^[0-9a-f]{64}$/.test(token)) throw new Error("Enter the 64-character lowercase hexadecimal management token.");
  let response;
  try {
    response = await fetcher.call(globalThis, "/admin/api/v1/policy", {
      method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(change), credentials: "omit", cache: "no-store", redirect: "error", signal,
    });
  } catch {
    throw Object.assign(new Error("Change outcome unknown. Refresh policy and audit before attempting another change. No automatic retry was made."),{operationId:change.request_id});
  }
  if (response.status === 409) throw new Error("Policy changed since review. Refresh the snapshot, cancel this review and review a new change.");
  if (response.status === 401) throw new Error("Management token rejected. The read token cannot authorize changes.");
  if (response.status === 400) throw new Error("Policy change rejected. No change was applied.");
  if (response.status === 422) {
    if (change.action === "pool_detach_host") {
      throw new Error("The pool host cannot be detached. Check remaining membership, retained charges and native route bindings.");
    }
    throw new Error(change.action === "host_draft_remove"
      ? "Server draft removal refused. Inspect enrollment and retained state."
      : change.action === "host_decommission"
        ? "Server decommission blocked. Ensure the server is paused or draining with zero active runners, charges, inventory, or pool/group links."
        : "Host placement prerequisites are unavailable. Refresh backend and placement status.");
  }
  if (response.status === 404) throw new Error("Management is disabled on this server.");
  if (!response.ok) throw Object.assign(new Error("Change outcome unavailable. Refresh policy and audit before attempting another change. No automatic retry was made."),{operationId:change.request_id});
  try {
    const ack = await response.json();
    if (ack.applied !== true || (change.request_id && (ack.request_id !== change.request_id || ack.action !== change.action ||
      ack.target !== change.target || ack.revision !== change.revision))) throw new Error();
  } catch {
    throw Object.assign(new Error("Change confirmation unavailable. Refresh policy and audit before attempting another change. No automatic retry was made."),{operationId:change.request_id});
  }
}

export async function fetchHostLifecycle(token, hostID, /** @type {FetchOptions} */ { signal, fetcher = globalThis.fetch } = {}) {
  if (typeof hostID !== "string" || !hostID.trim() || hostID.includes("/")) {
    throw new Error("Invalid server identifier.");
  }
  const response = await fetcher.call(globalThis, `/admin/api/v1/hosts/${encodeURIComponent(hostID)}/lifecycle`, {
    method: "GET",
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
    credentials: "omit",
    cache: "no-store",
    redirect: "error",
    signal,
  });
  if (response.status === 401) throw new SessionEnded("Read token rejected.");
  if (response.status === 404) throw new Error("Server not found.");
  if (!response.ok) throw new Error("Server lifecycle details are unavailable.");
  return response.json();
}

export class ReportChanged extends Error {}

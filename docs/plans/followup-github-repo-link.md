# Link a new GitHub repository from the controller

Status: opt-in new repository registration, disabled pool staging and non-active group membership staging are implemented for the qualified direct stock v0.2.2 path. Default discovery remains read-only. Brownfield pool adoption, lost-ACK UUID reconstruction, webhook provisioning and live activation are not provided.

## Implemented boundaries

- A read-only GitHub App [installation catalog](https://docs.github.com/en/rest/apps/installations#list-repositories-accessible-to-the-app-installation) reads fixed-origin bounded pages using one token snapshot and returns immutable IDs and current names only for approved repositories or owners. A missing entry is not evidence of deletion or sufficient write permission.
- The new `garmmanagement.Manager.EnrollReviewedRepository` coordinator records reviewed forge ID, immutable GitHub repository ID, credential/webhook recipe revision and pool/budget revision in the existing single-writer journal before dispatch. It records the acknowledged GARM UUID before exact readback. Replaying a confirmed plan does not contact the upstream; an ambiguous or pending write never repeats the POST.
- `RecoverReviewedRepository` normally requires the journaled UUID and authoritative readback. If the ACK and UUID were lost, only an independently qualified operation lookup may recover the UUID. The read-only lookup must bind the exact journal lineage, operation key, management identity, immutable repository ID, forge, reviewed recipe and budget revisions; an independent exact-UUID read must also confirm the same settled outcome. Recovery uses a compare-and-set on the local receipt so it cannot overwrite new evidence. Without this capability the write stays blocked. The controller never searches by slug or repeats a POST.
- The separate opt-in stock adapter implements an acknowledged new registration, optional disabled stage and staged group membership, as described below. It uses weaker stock observations rather than an upstream operation-key proof and never exposes an arbitrary upstream request or raw credential.

## Scope

Reuse the configured-repo picker, pool mapping (#128/#134), and disabled stock pool staging (#412). Support an operator linking a new repo and assigning its ordinary GARM pool to an existing shared budget.

## Requirements

- Resolve the authorized GitHub installation and immutable repository ID; preserve authentication boundaries and show permission or webhook prerequisites explicitly.
- Record exact reviewed GitHub/GARM identity and intended pool action before any mutation. Register the repo with stock GARM, then attach an exact existing pool or stage a reviewed new one. Do not claim success before verifying readback.
- Make duplicate links and retries idempotent. Recover after GitHub/GARM partial success or an unknown upstream outcome without duplicating hooks, pools or access.
- Apply the canonical budget membership workflow. Activation waits on verified allocator and stock compatibility; distinguish staged from active in the UI.

## Acceptance

Disposable GitHub/GARM fixtures cover renamed repo, existing registration/pool, insufficient authorization, lost reply, concurrent double link and a repo with no pool. No external registration or webhook changes during development.

## Estimate and release boundary

3–5 engineer-days under the existing credential and webhook model. Engineering estimate excludes rollout and access lead time. Build against disposable fixtures; no live infrastructure, GitHub installation, or production mutations are needed for this PR. Keep stock GARM and existing queue/runner ownership. Mark any unimplemented or unsupported path plainly; do not mistake a fixture or plan for active capability.


## Try discovery in the admin console

Set `admin.github_repository_discovery` in the private gateway configuration:

```json
{"installation_token_file":"/run/secrets/github-installation","allowed_owner_ids":[42]}
```

Use a dedicated, short-lived GitHub App installation token for github.com; the operator/secret manager rotates the private file, and discovery re-reads it on the next request. Do not reuse the browser's admin tokens. The account numbers are immutable GitHub organization/user IDs, not names or GARM UUIDs. The intersection of installation access and these owners is displayed. Newly granted repositories of those owners need no config edit. Pagination fails closed at 1,000 installation repositories. This reader does not create an installation, mint credentials or modify hooks.

Connect to the gateway admin console with the read token. Under **Link a GitHub repository**, choose **Discover GitHub repositories**, then a repository to review its name and exact ID. It makes no upstream request when the dashboard opens; each explicit refresh discards the previous selection. Turning on discovery does **not** enable a writer. No catalog is advertised and no upstream call is possible when this option is omitted.

## Check one candidate before registration

After selecting a repository, use **Verify current repository access**. This takes a new installation-token snapshot, resolves the numeric repository ID within the permitted installation account(s), then reads the current GitHub metadata and compares both the repository ID and its owner's numeric ID. The same token is used for both reads. Removed grants, inaccessible metadata, a reused slug, or identity changes between reads cannot produce a confirmed candidate. Archived or disabled repos are called out. Success proves read access at the time of review only; it does not imply webhooks can be written, the repo is registered in GARM, or capacity has been assigned.

## Stock v0.2.2 write boundary

Stock [creation parameters](https://github.com/cloudbase/garm/blob/fdb779af3b7e467cb71c6a77be2187e41bdfcef8/params/requests.go#L45-L54) take a mutable owner/name, credential name and webhook secret. The [stored response](https://github.com/cloudbase/garm/blob/fdb779af3b7e467cb71c6a77be2187e41bdfcef8/params/params.go#L866-L890) exposes a GARM UUID, not an immutable GitHub repository ID or client operation key. The [creation sequence](https://github.com/cloudbase/garm/blob/fdb779af3b7e467cb71c6a77be2187e41bdfcef8/runner/repositories.go#L32-L99) persists the row before starting the pool manager; an error can trigger compensating deletion. A matching slug in a list cannot prove which operation finished or that it will remain committed after a timeout. GARM's optional webhook-management routes are separate operations. An unrestricted create followed by a GET is not a qualified registrar. This is a runtime capability gap, not a missing assertion that can be solved by passing more fixture tests.

## Opt-in stock v0.2.2 new-repository path

For a qualified, directly administered **stock v0.2.2** deployment, configure `admin.garm_management.stock_repository_onboarding` alongside discovery, the existing exclusive-settings-writer and qualified-admission-routing requirements, and both management feature gates. This is not an option on the managed-supervisor or discovery-only path.

```json
{
  "stock_release": "v0.2.2",
  "recipe": {
    "controller_id": "11111111-2222-4333-8444-555555555555",
    "credential_id": 3,
    "credential_name": "example-approved-app",
    "endpoint_name": "github.com"
  },
  "recipe_revision": "<64 lowercase hex characters for the approved app and webhook recipe>",
  "budget_revision": "<64 lowercase hex characters for the approved budget recipe>",
  "webhook_secret_file": "/run/secrets/stock-repo-webhook",
  "webhook_preprovisioned": true,
  "disabled_pool": {
    "group_id": "22222222-2222-4222-8222-222222222222",
    "reviewed_workflow_labels": ["self-hosted", "linux"],
    "spec": {"provider_name":"capacity","max_runners":2,"image":"linux","flavor":"small","os_arch":"amd64","tags":["self-hosted","linux"],"template_id":43}
  }
}
```

Set `reviewed_workflow_labels` to the complete resolved `runs-on` labels of the chosen workflow. The startup check requires each reviewed label in `spec.tags`, case-insensitively as in stock GARM, and permits extra pool tags. Omission retains the staging-only contract. Neither the supplied label list nor exact disabled-pool readback proves exclusive routing or permits activation. Adding this check alone does not change the existing enrollment identity. The exact pool spec is still bound to the review and read back from GARM.

The named GARM GitHub App credential and the independently scoped discovery installation must have been qualified for the same installation. The approved webhook must be in place and use the exact configured private secret: the literal prefix `garm-repo-hook-v1:` followed by 64 lowercase hex characters of fresh random material. The full string is the webhook secret. This directory/file must not be shared with other credential roles; copied values are also rejected against the live and mounted credential roles. This endpoint does not add, edit, delete or probe a webhook. The release, controller UUID and visible GitHub App credential metadata are checked at the fixed GARM origin; the stock endpoint does not expose the app's private installation payload. Review is required with the separate management token; no browser-supplied endpoint, secret, pool specification or group binding is accepted. Discovery-only deployments are unchanged.

A positive, shape-validated stock HTTP response identifies its own exact GARM repository UUID. The controller stores that ACK before further I/O, reads the same UUID and checked credential back, and brackets the operation with independent GitHub repository and owner ID checks. Stock does **not** atomically store or compare the immutable GitHub ID. Exclude out-of-band GARM writers and GitHub slug reassignment during enrollment. Independent identity observations plus a positive ACK are explicitly reported as such, never as immutable upstream binding. A lost or malformed ACK holds the write journal: no slug lookup is accepted as recovery and the POST is not repeated. After a conclusively rejected pre-dispatch attempt (for example, an unreadable webhook secret), correct the prerequisite and select **Review GARM registration** again. The normal confirm button is shown only if the original plan and no-dispatch receipt match, no other write holds the journal and the current preflight passes. Reviewing sends no registration. A missing or malformed ACK remains an unknown write, not a pre-dispatch rejection. The **Reconcile recorded registration** action reads the previously captured UUID only. A completely lost ACK requires separate operator reconciliation; this implementation deliberately does not clear the hold automatically.

After a confirmed registration, an optional operator-only recipe can stage one **disabled** stock pool with zero idle, no shell and no enable action. The scoped operation reuses the existing disabled pool journal. Its target comes only from the exact durable repository receipt, and does not widen general GARM settings access. The controller checks the reviewed GitHub identity again after stock repository preflight and after exact disabled-pool readback, including observe-only staging. If identity verification fails after creation, the existing disabled-pool receipt is retained; the controller does not report a usable stage or repeat creation. A separate action records the proposed group membership in the management journal after verifying the selected group against the reviewed broker policy revision. The **live broker policy is never edited by this action**, so an unqualified pool cannot affect existing admission or be assigned capacity. Promotion must independently verify the current group, exact route/profile and observations before a separately reviewed live policy change. This action does not install an admission route or enable runners. Existing GARM repositories/pools (brownfield adoption) remain separate: #128/#134 records prove stock pool ownership by GARM UUID, not that an observed mutable slug still identifies exactly the reviewed GitHub repository. This flow refuses duplicates rather than adopting one by slug. Use the existing operator-owned route and policy workflow for an already-qualified pool.

### Reconcile an acknowledged disabled-pool creation

If **Stage disabled pool** failed after a complete, valid stock creation response,
the controller will have recorded a validated acknowledgement before trying its
readback. Select **Stage disabled pool** again once GARM is reachable. For that
previously attempted stage, the controller reads the exact recorded pool under
the original repository and checks the disabled state, exact reviewed spec and
current GitHub identity. It sends no second creation request, and only this
verified observation can settle the write hold. Recovery still does not stage
group membership or activate a runner.

A missing or malformed creation response, an old journal without the validation
marker, or a pending attempt with no recorded terminal outcome stays blocked.
A matching name, pool list or later row cannot replace that evidence. Preserve
the journal; do not clear the hold, replace the recorded UUID, or replay the
creation request.

### Select an approved existing disabled pool

After a repository has **already been registered by this controller and positively acknowledged in its local journal**, an operator can configure `disabled_pool.existing_disabled_pool` in the same private recipe without changing its original group or template:

```json
{"github_repository_id":42,"repository_id":"11111111-2222-4333-8444-555555555555","pool_id":"33333333-2222-4333-8444-555555555555"}
```

The confirmation previews that exact pool UUID. Staging reads only the specified stock repository and pool using the positively acknowledged repository UUID, checks installation identity again and verifies the disabled state, zero idle, matching provider/template/labels, and no returned instances. If any check fails it does not fall back to creation. Existing selection cannot establish a new repository registration, repair a lost acknowledgement or adopt a historical registration by matching a slug. Staging is a journal record only, never a remote pool write, and later group staging does not modify the live broker policy. A switch between existing and create modes is rejected after either mode has recorded a stage.

### Recovering and promoting staged membership

See [the operator procedure and qualification boundaries](../repository-promotion.md).
The saved-stage inspection is available with ordinary enrollment permissions;
it distinguishes original review revision from current policy and never needs a
second upstream write. Promotion is a separate, fresh, revision-bound action;
it requires a non-empty reviewed workflow label set. Its offline integration
path changes real policy atomically. Installed shared admission and enabling a
pool remain gated; absence of the route authority cannot be overridden by an
administrator supplying a flag or digest.

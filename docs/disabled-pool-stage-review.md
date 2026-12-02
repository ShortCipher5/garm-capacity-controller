# Review a confirmed disabled GARM pool

This is an optional, read-only step before repository activation. It checks one
already-confirmed disabled-pool creation in the controller's existing management
journal. It does not create, register, adopt, settle, enable, or reconfigure a
pool or repository. It does not change the admission ledger or grant capacity.
Stock GARM's repository UUID is not an immutable GitHub repository ID.

To opt in, add the following object to the existing private
`admin.garm_management` configuration, replacing all example pins with the
reviewed values for that bound journal:

```json
"disabled_pool_stage_review": {
  "request_id": "11111111-1111-4111-8111-111111111111",
  "repository_id": "22222222-2222-4222-8222-222222222222",
  "pool_id": "33333333-3333-4333-8333-333333333333",
  "forge_endpoint": "reviewed-forge-name"
}
```

Require existing journalled GARM reads, the exact repository UUID in
`repository_ids`, and GARM writes disabled. The discovery-only, managed
supervisor, and conditional-write configurations do not expose this review.

Use the existing loopback admin **read** bearer for
`GET /admin/api/v1/garm/disabled-pool-stage-review`. It takes no body, query,
or scope supplied by the browser. An off route returns 404. An unverified
stage returns 503 without details; inspect the existing journal, do not
repeat a CREATE to supply missing evidence.

A positive response contains only the exact request, repository and pool IDs,
provider/forge, protocol, spec and pool fingerprints, conservative read
timestamp, `pool_disabled: true`, and `activation_allowed: false`. The same
bound journal and unresolved-write barrier are checked before and after one
authenticated GET of that exact disabled pool. Pool drift and a pending or
unknown journal write refuse the receipt. The answer is an observation, not a
writer fence: it cannot stop later changes or authorize repository promotion.

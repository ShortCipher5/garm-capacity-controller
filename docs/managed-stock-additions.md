# Approve additional stock read scopes

Configure `additional_scopes_file` at commissioning time on each
`capacity-managed-writer` and `capacity-stock-reader` serving fleet demand
or inventory. Omitting the field retains the startup scope. Give each
service its own absolute path under trusted directories. The managed writer
requires root-controlled ancestors. Use a regular file owned by the service
user with mode `0600`, initially containing `[]`. Keep publishing authority
separate from dashboard and host enrollment. Replace the file atomically.

Use an array of approved GARM bindings. This example uses disposable IDs.

```json
[
  {
    "pool_id": "22222222-2222-4222-8222-222222222222",
    "repository_id": "33333333-3333-4333-8333-333333333333",
    "provider_name": "fixture-provider"
  }
]
```

1. Verify the repository, provider and pool already exist in the pinned
   stock service. Use canonical nonzero GARM UUIDs. A pool may appear once
   across startup and additions, with at most 1,000 total and 1 MiB per file.
   The stock operator still owns registration and external provider setup.
2. Approve the new tuple on every serving stock process before
   [staging gateway and provisioner inputs](guarded-dir-scaling.md#refresh-gateway-and-host-demand-without-a-restart).
   Verify the exact pool and fresh stock observations before confirming
   writer enrollment. A service reloads the file on each affected request.
3. Keep all entries available through drain, exact retirement and confirmed
   detachment. Only then remove the entry. If a read fails, restore the last
   verified file and reconcile. A missing, malformed or changing file blocks
   affected reads. Direct startup pool lookups and original metadata routes
   remain available. Removing an approval cannot release a charge.

The addition exposes queued demand for the repository and pool facts for
the exact tuple. Inventory includes sanitized rows for **every** instance
of an approved provider, including unknown pools, so an unexpected resource
cannot disappear from accounting. Approve only providers whose full
inventory the pinned reader may see.

The existing managed writer metadata route checks the pending instance,
provider and repository at stock before returning JIT material. Read-only
listeners still refuse metadata. The approval cannot change endpoints,
credentials, settings writes, history, or the separate Tier 3 collector
scope. A changed complete site still requires its own verified cutover.

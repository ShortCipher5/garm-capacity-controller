# Repository enrollment: inspect, review and confirm

Once the GitHub App grant, exact stock registration and disabled pool have been
verified and the group membership staged, choose **Check saved stage and current
membership**. It reads the durable stage, current broker policy revision and
exact repository/pool/group membership. This works after restart; use the
recorded registration and stage the same disabled pool to return to this screen.
A changed policy does not overwrite the historical stage. This operation does
not enable the pool, change a route, or issue grants.

**Review previously staged membership for promotion** is a separate operation.
A trusted handoff adapter must fence the exact ordinary-create routes and any
competing writers for the resource domain through commit. The gateway rereads
the stock pool while the fence is held. Review binds both ledger and management
lineages, immutable GitHub ID, repository/pool/group, non-reused route revision,
current policy revision and immutable profile/provider/host bindings. A positive
confirmation atomically assigns the new repository and its pool to the existing
group at weight 1 and zero warm idle, without raising a group or pool ceiling.
Changed proof needs a new review. On a lost response, inspect current membership
before taking further action.

No installed fence provider exists in this release. A GARM readback, a config
flag and an inactive route are not authorities for ordinary creates. Installed
ledgers reject promotion even if an adapter is plugged in by mistake; the
positive coverage is an actual policy change on an offline integration ledger.
Production support requires the independently qualified shared-admission path,
not a switch enabling this test. Membership itself never enables a GARM pool.

## Boundaries of automatic setup

* **Webhook:** preconfigure the GitHub App webhook using the deployment's
  independent webhook secret. A token for reading installation repositories
  is not an App-owner hook-management credential. This implementation does not
  overwrite a shared App webhook or request broader permissions.
* **Existing repository:** the original, exact GARM registration receipt and
  independently reverified immutable GitHub identity are required. A stock row
  with the same owner/name, even containing a plausible pool, is insufficient
  to adopt a preexisting unmanaged repository. Brownfield import would need
  independently authoritative, immutable evidence binding those two IDs.

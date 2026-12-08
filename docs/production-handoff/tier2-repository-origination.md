# Tier 2: Repository origination boundary

Register and unregister in native GARM on stock v0.2.2. The controller guides
the verified handoff, records the exact association, and manages the linked
scope. Automatic origination requires an explicitly commissioned compatible
endpoint.

## What the pinned stock build can prove

The audited source is [stock GARM v0.2.2, exact commit `fdb779af3b7e467cb71c6a77be2187e41bdfcef8`](https://github.com/cloudbase/garm/tree/fdb779af3b7e467cb71c6a77be2187e41bdfcef8).

- [Create request](https://github.com/cloudbase/garm/blob/fdb779af3b7e467cb71c6a77be2187e41bdfcef8/params/requests.go#L45-L53): takes owner/name and a credential **name**, not numeric GitHub repository, owner or App installation IDs, nor an origin request key.
- [Runner create](https://github.com/cloudbase/garm/blob/fdb779af3b7e467cb71c6a77be2187e41bdfcef8/runner/repositories.go#L32-L87): requires admin, resolves the credential by name, checks the slug and starts a repository pool manager. [Storage](https://github.com/cloudbase/garm/blob/fdb779af3b7e467cb71c6a77be2187e41bdfcef8/database/sql/repositories.go#L33-L77) and [repository model](https://github.com/cloudbase/garm/blob/fdb779af3b7e467cb71c6a77be2187e41bdfcef8/database/sql/models.go#L308-L331) retain the slug, forge endpoint and credential relationship, not the immutable GitHub IDs.
- [API response](https://github.com/cloudbase/garm/blob/fdb779af3b7e467cb71c6a77be2187e41bdfcef8/apiserver/controllers/repositories.go#L53-L64): can return the original GARM UUID, but stock has no request-keyed original acknowledgement to recover after a lost reply. GitHub reads before and after a stock create cannot close that gap or lock a mutable slug or credential across systems.

## Native stock handoff

Commission the exact UUID captured from native administration and independently
pin the numeric GitHub repository and owner, forge and GARM App credential
metadata. Add Server checks authenticated GitHub observations, the pinned
native controller and credential revision, and the exact registration. The
operator confirms the verified local link or refreshes it against the current
readback. A confirmed manual link can feed disabled pool staging and dormant
group review. Resolve an ambiguous native operation in native GARM before
commissioning a link. See [guided enrollment](tier2-prepared-stock-onboarding.md).

[Original acknowledgment recovery](../repository-registration-origin.md#operator-recovery-for-an-already-acknowledged-registration)
continues to use the separate controller origination journal.

## Optional compatible origination

Commission a separate default-off, installed origin writer at the GARM
transaction boundary. This requires a compatible managed build or an upstream
extension; a proxy around stock POST, a gateway sidecar database, or direct
gateway SQL into the stock database cannot provide atomic origination. Keep
prepared stock as a supported option and qualify the exact managed build,
schema, rollback behavior and dedicated credential before enabling this lane.

1. Pin one configured GitHub source, numeric repository and owner, exact reviewed
   slug, and the verified GitHub App and installation allowed to access that
   repository. Separately pin the controller, writer role/epoch, forge, credential
   record and revision, and journal lineage. No browser-selected metadata,
   secret, or reusable stock-admin token crosses this boundary.
2. In one native transaction, bind the canonical request ID and payload digest,
   check exact credential revision and uniqueness, create a **dormant**
   repository with its immutable GitHub identity binding, and retain the original
   UUID/acknowledgement before returning. No pool, worker start, placement grant or
   activation. Numeric IDs remain authority; a stale slug or GitHub observation
   fails closed rather than claiming a cross-system transaction.
3. On restart, use a read-only receipt path keyed to the same request and trusted
   scope. Confirm the original receipt plus exact UUID readback. Missing or
   ambiguous evidence stays held; do not repeat create or look up a slug.

Acceptance fixtures: reject same-slug replacement, changed owner/App installation
or credential revision, wrong writer epoch, existing foreign rows and altered
request bytes; prove concurrent duplicate requests produce one row; interrupt
before commit and after commit/before reply, then recover only the exact original
receipt without a second create. Demonstrate no admission or activation effect and
fail-closed startup on incompatible or unapproved builds. These fixtures do not
qualify a live installation.

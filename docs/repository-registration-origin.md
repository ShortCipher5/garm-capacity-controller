# Experimental repository registration origin

This package-private coordinator has **no installed caller or writer**. It
does not add a service endpoint, a CLI command, a credential, a stock HTTP
mutation or a database migration. Its positive fixture uses disposable local
SQLite, the existing GitHub identity reader against a local TLS server, and
a stock writer implemented only in a test.

A future independently qualified, fixed-scope writer must be selected before
any request. The coordinator verifies the configured exact immutable GitHub
identity, commits a canonical intent in the existing management journal,
rechecks GitHub and issues at most one request through that authority. It can
capture only the validated positive response's exact GARM UUID, durably
before any readback. A fully checked completion means **historical positive
acknowledgement plus a matching readback**. It neither asserts durable
upstream immutable binding nor makes a repo or pool active.

Unknown or malformed acknowledgement, loss of readback, or an interrupted
transaction holds the existing global uncertain-operation slot. No exact
UUID is invented from a slug, list, retry or caller JSON. A known
acknowledgement is preserved for qualified review but this slice does not
recover an unknown operation. A definitively uncalled writer can be recorded
as rejected; even this is not automatically retried. Existing #524/#526
read-only routes are unchanged.

Stock GARM v0.2.2 does not persist a GitHub repository ID on its repository
row. GitHub observations bracketing the stock acknowledgement are not an
upstream slug lock, a writer fence, or authority to run work. An installed
writer would require its own qualification and verified App/forge binding.

## Read-only recovery status

The existing authenticated GARM settings overview can describe a held original
registration from the newest 64 audit entries. It distinguishes no recorded
acknowledgement in that view, an acknowledgement without confirmed readback in
that view, and unavailable or mismatching evidence. It is not complete journal
history or proof of the remote outcome. No acknowledgement in the bounded view
does not mean the original request failed; a name match cannot resolve it.

The diagnostic discloses no registration UUID, repository identity, or writer
credentials. It checks the journal file identity before and after a separate
read-only query, which detects ordinary replacement but not replacement followed
by restoration. It neither clears the hold nor re-presents the request.

## Read-only preactivation observation

The private helper joins the original confirmed GARM registration receipt to a
later confirmed disabled stage on its exact returned repository UUID and pool.
It reuses the pinned GitHub identity reader twice around one exact disabled
GARM pool GET. It then checks that both local records still match and no write
is unresolved. A current name match or unknown write cannot substitute.

The caller-capped five-second monotonic deadline and original journal path
identity are checked at both fixed HTTP read dispatch points and again before
returning, including after the GARM transport lock and GitHub token resolver.
This is a local check before handing off each request, not an atomic lock
shared with either upstream. An ordinary pathname
replacement is refused; replace-and-restore cannot be detected by this bracket.
The opt-in operator route below calls this helper and changes nothing. A successful
observation does not install a route, establish an exclusive writer or an
immutable current GARM↔GitHub binding, or authorize activation.

## Opt-in operator review

The existing GARM settings page offers a manual, authenticated
**Review configured repository and pool** when all three fixed scopes are
present: the existing `admin.github_repository_review`, the existing
`admin.garm_management.disabled_pool_stage_review`, and the new
`admin.garm_management.repository_preactivation_origin_request_id`. The
latter is the exact request ID of the original confirmed registration in
the same journal, not a GitHub or GARM repository ID. It is not provided
by the browser. The two existing configured GARM locators must agree.
Read-only journal mode is required; managed supervisor, discovery-only,
and optional write modes are rejected for this review.

The optional `GET /admin/api/v1/garm/repository-preactivation-review`
uses the existing read token. It exposes only the historical
acknowledgement status, the disabled observation and its timestamp, and
`activation_allowed: false`. There is no polling, action, credential
disclosure, or retry/clear choice. A missing, conflicting, or ambiguous
receipt fails closed. The check runs on a separate query-only SQLite
connection without taking the writer transaction, checks original audit
receipts for both operations, and refuses journals above 4,096 audit
rows rather than inferring from partial history. The existing GARM
recovery section still explains
that an unresolved request cannot be settled by a current read.

## Uninstalled activation and exact recovery contract

The next, private layer accepts only a fresh preactivation review and a
separately qualified writer that holds **both** the exact admission route
and the installed writer boundary through dispatch. Its fixed permit
binds the original registration, immutable GitHub owner/repository IDs,
the acknowledged disabled pool and fingerprints, membership receipt,
ledger and admission revision, writer identity and epoch, and exact
source revision. None may come from browser input or ordinary GARM GETs.

It records one canonical intent before invoking the qualified writer.
Only the original durable receipt can confirm activation or positively
reject it as having no effect. An absent, malformed or conflicting
receipt holds the journal. A restarted coordinator can only look up that
original receipt from the same authority; it does not issue another write,
read current desired state as confirmation, or retry an unknown operation.
The generic reconcile path refuses this lane.

No installed writer implements this contract. The stock GARM v0.2.2
settings paths are not accepted: a fresh GET, non-atomic PUT, or the
conditional settings tuple that excludes enablement are insufficient.
The local fixture demonstrates the management journal, one separate
disposable conditional source transaction and its exact original receipt;
it does not establish real writer exclusion, live admission membership,
GARM/Incus activation, or rollback protection. There is no browser or
runtime activation path and no credential or schema change.

## Operator recovery for an already acknowledged registration

This is off by default. It uses the same configured GitHub repository review,
one allowlisted GARM repository UUID, and the exact original management
journal request ID in `admin.garm_management.original_registration_recovery_request_id`.
The local admin also needs its protected, separate `management_token_file`.
Do not supply a repository name or reconstruct a request ID from a name. If
preactivation review is configured too, both actions must refer to the same
original request. Recovery does not require a disabled pool to already exist.

This option is rejected with GARM write, managed-supervisor, discovery-only
or conditional-write modes. It does not switch on ordinary management.
The GARM settings page offers the action only while the configured original
request has a recorded acknowledgement and unconfirmed readback. A read token
may see that it is available; only the separate authenticated operator can
submit the same-origin confirmation request for the exact configured
original request. The handler requires an empty request body (a short,
bounded clean EOF on HTTP/2) and rejects declared request trailers. Go does
not expose undeclared HTTP/2 trailers to this handler, and trailer fields are
not inputs to this action. A stale condition fails before reading either
source.

The readback performs fixed authenticated HTTPS GETs only. It checks stock
GARM v0.2.2 and the exact controller on both sides of reading the original
acknowledged repository UUID, matching GARM's configured GitHub App
credential record ID, name, type, and GitHub.com forge configuration. This
does not establish the upstream App installation ID. The stock observation
is bracketed by independently pinned GitHub numeric identity reads. The existing stock GARM credential may be an admin token; this adapter
cannot dispatch writes and does not turn the token into an upstream read role.
If the complete canonical audit, current source, or returned binding does not
match, the local hold remains. A successful readback records only local
confirmation; it does not replay creation, recognize an unacknowledged
repository, permit activation, or clear any unrelated operation.

## Selected existing-pool identity (uninstalled)

The creation-backed route above requires an original pool-creation UUID
acknowledgement. It does not treat a previously existing pool as having such
an acknowledgement. Existing-pool promotion drafts must not be merged as if
they supplied one to this route.

The separate admission-ledger reader `ReviewSelectedExistingPool` verifies one
prior independently pinned selection. It requires a fresh opaque read from a
pinned managed supervisor, not the raw bearer path, and compares the exact GARM
controller, repository and pool UUID, provider role, stable stock projection,
immutable broker profile sequence, selected native domain, and its current
protected host binding. The provider leaf is checked against the saved local
profile, not established afresh by the stock observation. The active admission
ledger must match its separately pinned public lineage fingerprint. A later
profile revision is not silently substituted, even if its other fields match.
Every historical selected-pool revision must match the same repository,
source and full provider authority, including name and client leaf. The same
requirement applies to same-repository sibling history except for each
sibling's distinct pool UUID. Distinct sibling credentials remain unreviewed,
even if their assignment is intentional; current heads alone cannot clear
historical ambiguity. The query checks complete canonical history or refuses
past the 65,536-audit-row limit. This is a committed read-only WAL snapshot,
not writer exclusion. A concurrent writer can still change state after it.

This is an uninstalled corroboration for a future read-only review. To report
selected-existing preactivation, a caller still needs the original acknowledged
GARM repository creation with its independent numeric GitHub repository and
owner identities, current pinned GitHub reads and an exact disabled pool
settings observation for the same scope. The stable stock ownership fingerprint
is not the full settings fingerprint. These checks do not establish a missing
original receipt, qualify a protected writer, install placement/admission,
or permit activation. There is no caller, new route, DB schema or write effect.

### Selected-existing source join

A separate uninstalled reviewer can now combine that corroboration with the
original **repository registration** ACK and its confirmed readback. Its fixed
inputs include the independent numeric GitHub repository/owner, exact scoped
GARM repository/pool, original registration request, admitted host/profile,
and previously reviewed disabled pool settings fingerprint and canonical
stock template specification. That settings fingerprint is a comparison pin,
not an acknowledgement, a writer revision or authority to see a different
pool. A deployment lacking one of those independently qualified inputs
cannot use this path.

It reads the complete bounded committed registration journal, refuses any
pending or unknown operation, and verifies the fresh admitted selection. Two
pinned GitHub identity GETs bracket the authenticated stock v0.2.2 reads:
`controller`, exact repository with its App/forge metadata, exact disabled
pool, and the same controller again. Before each outbound read the guard
checks the original management and admission paths, the held admission
lineage, and the selected witness's original age against a monotonic cutoff.
No subsequent read starts after a failed check, and a new local read cannot
renew the original observation. The final check rereads both the journal
and selection. These are timed observations, not a shared snapshot, writer
exclusion, or detection of replacement followed by restoration between
checks. Stock settings readback is never a substitute for the distinct
original registration ACK.

The selected-existing result has no pool-creation acknowledgement, durable
stage ID, installed route, admission grant or activation authority. It
does not become the creation-backed preactivation observation. Neither
writes nor recovery are invoked, and there is no operator UI route,
automatic credential selection, installed writer, or rollout in this slice.

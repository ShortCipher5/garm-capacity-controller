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
The helper has no runtime caller or endpoint and changes nothing. A successful
observation does not install a route, establish an exclusive writer or an
immutable current GARM↔GitHub binding, or authorize activation.

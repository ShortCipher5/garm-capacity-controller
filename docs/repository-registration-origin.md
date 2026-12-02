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

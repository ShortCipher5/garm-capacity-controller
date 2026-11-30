# Repository enrollment: inspect, review and confirm

Once the GitHub App grant, exact stock registration and disabled pool have been
verified and the group membership staged, choose **Check saved stage and current
membership**. It reads the durable stage, current broker policy revision and
exact repository/pool/group membership. This works after restart; use the
recorded registration and stage the same disabled pool to return to this screen.
A changed policy does not overwrite the historical stage. This operation does
not enable the pool, change a route, or issue grants.

**Reconcile recorded registration** checks the exact acknowledged stock UUID and
the reviewed GitHub identity again, even if the journal already records success.
If the row is missing, mismatched or temporarily unreadable, the UI does not
report a current registration. The original receipt is retained. Do not register
again or substitute a same-name row; restore visibility of the original identity
and reconcile again. No stock write is sent by reconciliation.

**Review previously staged membership for promotion** is a separate operation.
A trusted handoff adapter must fence the exact ordinary-create routes and any
competing writers for the resource domain through commit. The gateway rereads
the stock pool while the fence is held. Review binds both ledger and management
lineages, immutable GitHub ID, repository/pool/group, non-reused route revision,
current policy revision and immutable profile/provider/host bindings. A positive
confirmation atomically assigns the new repository and its pool to the existing
group at weight 1 and zero warm idle, without raising a group or pool ceiling.
Changed proof needs a new review. On a lost response, inspect current membership
before taking further action. If the membership committed but its enable-journal
record was not confirmed, choose **Review saved membership receipt**, then
**Resume pending enable journal without changing membership**. A fresh session
can rediscover the ticket; no saved browser token or previous response is needed.
The exact original promotion receipt must match the freshly fenced pool,
provider, ledger, route and policy revision, and the pool must remain disabled
and uncharged. A matching name or current group membership is not proof. If
the receipt or scope differs, stop and reconcile; do not remove and re-add the
membership. Resuming records an intent only, not an upstream enable. If the
journal already reports the pending intent, inspect that record instead.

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

### Check the App webhook before registering

Run this from the GitHub App owner's environment, not the gateway. Pipe in a
fresh App JWT issued by the owner's existing credential workflow (not an
installation access token, personal token or private key). The command only
makes authenticated GET requests; it never modifies the App or forwards the
credential to the expected webhook URL.

```sh
# Feed the short-lived JWT on stdin, without putting it in argv or shell history.
go run ./cmd/garm-repo-webhook-check -app-id 12345 -webhook-url https://runners.example.invalid/webhook < /secure/short-lived-app.jwt
```

This checks the exact App ID, the `workflow_job` subscription and App-wide
webhook URL, TLS verification and JSON payload format. Its output explicitly
does **not** verify the masked secret or runner execution. Optional
`-delivery-id`, `-installation-id` and `-repository-id` (all three) verify
one exact, recent, 2xx `workflow_job` delivery to that URL from the selected
App installation and immutable repository. Use the GitHub delivery ID from
the controlled workflow. The command never shows the payload and does not
request a replay. A 2xx is ingress evidence, not runner dispatch. To accept the
installation, verify the matching private secret is configured on both sides
and validate a controlled workflow through the configured endpoint. A matching
readiness result does not authorize overwriting the App-wide webhook or
adopting a stock row. See GitHub's
[App webhook API](https://docs.github.com/en/rest/apps/webhooks?apiVersion=2022-11-28).

Controller **Review GARM registration** distinguishes a new candidate that
passes the scoped stock checks from an already recorded registration, an
unresolved journal operation, a duplicate without a receipt, and a missing
private webhook file. It performs no new registration and does not infer
identity from matching GARM names.

### Preflight a dedicated runner App

For a new dedicated App (not a shared existing App), add the exact numeric
App owner, installation account, and installation IDs to the owner-side
check:

```sh
go run ./cmd/garm-repo-webhook-check -app-id 12345 \
  -dedicated-app-owner-id 11111 -dedicated-account-id 22222 -installation-id 33333 \
  -webhook-url https://runners.example.invalid/webhook < /secure/short-lived-app.jwt
```

Bootstrap preflight expects exactly one active installation, choosing
**selected repositories** on the intended user or organization. Both the App
and its installation grant have only repository Administration write,
Metadata read, and Actions read, with only the `workflow_job` subscription.
The check rejects a paginated/incomplete inventory, another installation, extra
grants, suspension, or an unexpected endpoint/TLS configuration. This is a
deliberately narrow policy for repository pools, not organization-wide runners
or a general GitHub App updater. Recipient repositories must still pass the
controller's independent immutable-ID enrollment review.

Configure the URL and secret once using the App owner's secured setup, then
run the check. A match is an observation of current scope, not a lock on
GitHub settings, proof a credential is exclusive, validation of the signing
secret, or permission to rewrite a shared App-wide hook. For the underlying
APIs, see [GitHub App installations](https://docs.github.com/en/rest/apps/apps?apiVersion=2022-11-28#list-installations-for-the-authenticated-app),
[workflow job permissions](https://docs.github.com/en/webhooks/webhook-events-and-payloads#workflow_job),
and [stock GARM credentials](https://github.com/cloudbase/garm/blob/v0.2.2/doc/credentials.md).

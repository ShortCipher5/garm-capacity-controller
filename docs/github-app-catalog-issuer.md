# Dedicated GitHub App catalog credential issuer

This package is source-only and has no gateway startup, switch, job-observer
credential, browser route, or mutation caller. It includes a scoped catalog
API for a future reviewed caller, not an activated production catalog. The only
upstream POST exchanges a short-lived App JWT for an installation credential.
No code registers repositories, edits pools, or changes scheduling.

## Activation prerequisites (not implemented)

- A separate GitHub.com App configured for repository **Metadata: read** only.
  Install it on one reviewed organization or user with **Only select
  repositories** and review the approved selection. The app and token response
  must both report exactly the expected permission and selection. Enterprise
  installations, all-repository grants, and broader Apps are not accepted.
- Independently reviewed numeric App ID, installation ID, owner account ID,
  and owner type; dedicated locally held App RSA key and separately pinned
  public half. The signer must honor cancellation and never log key material.
  Trust roots and system clock must come from the same reviewed setting and
  are not provided by this source. Do not use a PAT, user token, generic
  observer token file, or browser-supplied credential or endpoint.
- Hosted verification with the exact GitHub.com API version and a disposable
  App is separate. In particular, confirm GitHub actually returns explicit
  metadata permission and selected scope in a permission-restricted exchange.
  This decoder fails closed on missing evidence and oversize responses. It
  never guesses from a bearer prefix or treats public endpoint success as
  identity evidence. No GitHub credential or process was exercised by fixtures.

## Evidence boundary

The TLS client sends a locally verified RS256 JWT to two fixed paths only:
the authenticated installation GET and then the token POST for the same
numeric installation. The GET must match the pinned App, installation,
account, target, type, unsuspended state and reduced scope before POST.
The POST asks only for Metadata: read. Its response must affirm that scope
and selected repositories and have a plausible, unexpired lifetime. Returned
URLs are ignored. No token, raw response body or operational errors are
returned for display. A one-exchange gate and bounded no-follow transport
cover each attempt; the code does not retry a failed token exchange.

List and Review each mint exactly one fresh, opaque snapshot inside the same
bounded operation. The operation owns its requests and pinned no-redirect
transport. The bearer lives only in a private closure and no raw request or
response leaves the library. The operation refuses to disclose results if
the snapshot expires, the clock is earlier than issuance, or the context is
canceled. The captured local deadline cannot be extended by a wall-clock change.

List returns only the sanitized IDs and names for the pinned owner. It caps
the snapshot at 10 pages of 100 results, 1 MiB per response and 30 seconds
overall. The count and expected page length must agree from page to page;
a nonterminal page needs a consistent GitHub Link header. A terminal page may
omit Link but must not advertise a next result. Every supplied relation must
agree with the expected fixed route and page; Link URLs are never followed.
Duplicates or foreign-owner rows invalidate the entire observation, and no
partial rows are delivered. Review accepts only a
numeric repository ID and performs its own complete listing; a detail GET
can only follow a member of that exact observed installation. It then checks
the numeric repository and owner IDs and exact names again, and exposes only
the result fields and archive/disabled observations.

Neither List nor Review gives GARM any right to register or activate the
repo. GitHub's listing and detail are not an atomic authorization transaction
and do not prove access remains unchanged. A missing/unavailable row is not
evidence of deletion or a reason to reuse old authentication.

References: [GitHub App JWT](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app),
[installation identity](https://docs.github.com/en/rest/apps/apps#get-an-installation-for-the-authenticated-app),
[installation credential issuance](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app), and [GitHub's pagination contract](https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api#using-link-headers).

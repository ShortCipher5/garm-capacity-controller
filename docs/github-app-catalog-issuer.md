# Dedicated GitHub App catalog credential issuer

This package is source-only and has no gateway startup, switch, job-observer
credential, browser route, or mutation caller. It is not a production catalog.
The only upstream POST exchanges a short-lived App JWT for an installation
credential. No code registers repositories, edits pools, or changes scheduling.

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

A future catalog transport in the same package must hold the opaque exact
snapshot and use the existing private authorization method only for bounded
catalog GETs. The raw credential lives only in a closure, not in a
recursively printable field. Reuse the pinned client and recheck expiry
before exposing sanitized results, and reopen review on a fresh issue/expiry rather than silently
rotate credentials mid-pagination. Separately verify each live candidate's
numeric repository and owner IDs. The proof comes from GitHub's current
installation response followed by issuance; it is not an atomic GitHub
repo-membership snapshot, indefinite access proof, or GARM registration.

References: [GitHub App JWT](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app),
[installation identity](https://docs.github.com/en/rest/apps/apps#get-an-installation-for-the-authenticated-app),
[installation credential issuance](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app).

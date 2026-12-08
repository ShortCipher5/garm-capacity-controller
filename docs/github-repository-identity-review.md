# Verify one configured GitHub repository identity

The optional admin read checks one preconfigured numeric GitHub repository ID
and exact case-preserving `owner/name` against the real GitHub API. It uses the
existing protected demand observer's approved GitHub read credential,
allowlist, endpoint and TLS trust. No new token, catalog enumeration, polling
worker, upstream write, admission change or GARM registration is introduced.

With `demand_observer_config_file` already configured, add this object under
the existing private `admin` configuration. Example values are not defaults:

```json
"github_repository_review": {
  "garm_id": "11111111-1111-4111-8111-111111111111",
  "github_id": 123456789,
  "slug": "reviewed-owner/reviewed-repository"
}
```

The GARM UUID is only the existing observer's locator for this exact slug.
If disabled-pool stage review is also configured, its GARM repository UUID
must match this locator. That check prevents mixing scopes, but neither
observation proves GARM durably links its row to the immutable GitHub ID.

With the normal admin read bearer, call
`GET /admin/api/v1/repository-identity-review` on the existing loopback admin
listener. No query, request body, or dynamic repo selection is accepted.
An unset review is unavailable. The source returns one bounded authenticated
metadata observation; a redirect, changed slug, mismatched ID, vanished
access, or ambiguous metadata fails closed. IDs in the response are decimal
strings to preserve precision. No response is cached or used as an enable
permit. Both `garm_binding_verified` and `activation_allowed` remain false.

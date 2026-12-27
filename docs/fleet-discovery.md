# Fleet feature discovery

Use Availability after fleet sign-in, or open `/#operator` with a certificate. The latter deliberately drops the token on navigation. Enter it again only on the chosen operator screen. Existing bookmarks recheck availability before the first read. Capture the management view with the existing capacity-policy TLS options and the `capabilities` subcommand. It requires no policy-document switch.

| Principal on the fleet TLS listener | GET under /admin/api/v1 | Example results |
| --- | --- | --- |
| Read bearer | capabilities | An expired inventory gives stale / inventory_expired. An unqualified ZFS backend gives unsupported / backend_unqualified. Management features are omitted. |
| Operator certificate and separate management bearer | control-capabilities | Includes fleet reads and controls. With maintenance off expect disabled / feature_off. Recovery review stays available independently of action enablement. |
| Granted repository administrator certificate alone | control-capabilities | Only team, capacity request and workflow preference. An individual route still needs fresh approval. |
| Server operator certificate alone | control-capabilities | Only team and maintenance request. |
| Developer or auditor certificate alone | control-capabilities | Only the scoped team surface. |
| Revoked, expired, mixed delegated credentials or wrong generation | protected discovery | No catalogue. The legacy read bearer cannot widen delegated access. |
| Other listeners or older builds | neither surface promised | Treat missing routes or versions as unknown. |

Version 1 reports the active generation, an opaque site digest, source revision when embedded, role, configuration and evidence states. Ready describes the named surface or input. It does not attest installed qualification, warrant admission or grant permission. Unconfigured means a required input is absent, unavailable means no usable evidence, degraded signals incomplete coverage or role attention, and blocked identifies an explicit hold. Simulation is detached. No list of secret paths, endpoint URLs or other tenants is returned.

Discard on identity or scope change, on generation, revision or build change and at the earliest applicable deadline. The catalogue lease lasts at most 30 seconds. A stale row may show its original earlier evidence deadline. The console clears discovery on hide and the writer validates authority again at response time. Never persist the bearer, reuse a catalogue as proof or infer access from a static client bundle.

# Disposable two-repository split ingress

This source-only command is separate from stock ingress and is not included in
production deployments. It accepts an explicitly reviewed configuration for at
most 24 hours and stops both listeners on expiry or listener failure. A failed
or pending enrollment is not permission to enable the public route.

Build on Linux with `go build ./cmd/capacity-pilot-ingress`. Invoke as
`capacity-pilot-ingress --allow-disposable-pilot-ingress /absolute/protected/config.json`; explicit disposable-pilot authorization is required. Run as root only on a disposable authorized host.
All configuration and certificate/key/secret files must have absolute,
canonical paths below real root-owned directories with no group/other write
permission; files must be root-owned and owner-only. Deliver credentials by
the existing protected enrollment channel, not logs, Git, or arguments.

Configuration is one strict JSON object with these fields:

- Controller: exact lowercase controller UUID.
- PublicListen: explicitly approved literal public IPv4, port 443.
- PublicCertificate, PublicKey: PEM chain and key; system-trusted IP SAN
  certificate, valid through pilot expiry.
- PrivateListen: separate literal RFC1918 IPv4 and port.
- PrivateCertificate, PrivateKey, PrivateCA, PrivateCAFingerprint: private
  listener PEM certificate/key, pinned CA PEM and lowercase SHA256 DER hash;
  leaf must cover the private listener IP and remain valid through expiry.
- PrivatePeers: only exact authorized source IPv4 addresses.
- Upstream: exact approved RFC1918 relay or 127.0.0.1, port 18443.
- StockCertificate, StockFingerprint: exact stock TLS leaf PEM and lowercase
  SHA256 DER hash; TLS authenticates 127.0.0.1 and checks the pin.
- Scopes: exactly two objects, each with ID (numeric repository ID), Owner,
  Name, SecretFile (absolute path to native enrollment HMAC secret).
- Pending: true during initial enrollment; both SecretFile fields must be
  empty, so all public requests fail closed. After the independent identity
  and enrollment record review, prepare a new protected configuration with
  Pending false and both distinct native secrets. Secret files contain the
  exact 64 lowercase ASCII hexadecimal characters (no newline; do not decode).
  Explicitly restart the disposable process with that exact reviewed config.
- ExpiresAt: canonical UTC RFC3339 instant, at most 24 hours from startup.

Public traffic permits only the exact controller-suffixed POST route
`/webhooks/{Controller}`, two pinned repository identities, the native
repository target type/ID, and signed workflow_job/ping bodies (strict SHA256
HMAC, raw bytes preserved). Only after those checks, the edge relays to the
fixed native stock route `/webhooks`, which stock v0.2.2 supports and its
prebootstrap internal ingress permits without a controller ID. A public
request to the bare path remains denied. No query, redirect, upgrade,
arbitrary header or alternate path is forwarded. Public responses never
expose the upstream body. Private traffic permits only the
stock ingress metadata/callback routes, exact peer IP and native Bearer auth;
stock verifies the native token itself. Both paths use the existing fixed
stock ingress over the pinned TLS relay. No admin route is exposed.

The edge's tests use fictional scope credentials. They establish configured
route, signature and TLS behavior locally, not actual GitHub delivery,
independent configuration approval, host network isolation, or installed
two-repository workload acceptance. Those remain separate commissioning
checks. No production listener, pool, or stock configuration is changed.

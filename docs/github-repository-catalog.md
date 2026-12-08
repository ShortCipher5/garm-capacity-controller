# Opt-in GitHub repository catalog

The private admin dashboard can list repositories chosen for a dedicated
GitHub.com App and review one positive numeric repository ID. Repository
registration, linking, and activation remain unavailable. There are no GARM
writes, admission changes, background catalog polling, or automatic setup.

## Configuration and custody

- Permission is the existing authenticated **owner-wide admin read** role on
  the loopback TLS listener. Every holder of that role can see the selected
  repository metadata if enabled; do not enable it when those holders are
  not authorized for the selected private repositories.
- Review a separate GitHub.com App with only repository **Metadata: read**
  and a selected-repository installation for the intended owner. Record the
  app ID, installation ID, numeric account ID and its explicit User or
  Organization type. This is not the generic CI/job observer credential.
- Supply a dedicated owner-only RSA private key file (PKCS#1 or PKCS#8 PEM;
  2048–4096 bits, exponent 65537) and approved owner-only CA bundle. Paths
  must be absolute and canonical; final symlinks are refused, as for other
  gateway credentials. The installed gateway account and parent directories
  remain trusted. Bind the private key to the independently reviewed SHA-256
  of its public key's DER SubjectPublicKeyInfo and the CA bundle to the
  independently reviewed SHA-256 of its exact bytes. Do not place keys,
  tokens, or passwords inline, send them to the browser, or reuse the
  controller TLS key or the admin/management credential. The signer is refused
  if its public key matches either the actual provider gateway or admin
  listener TLS leaf, including copies or hardlinks at different paths.
- Set `admin.github_repository_catalog` in the private configuration using
  `app_id`, `installation_id`, `owner_id`, `owner_type`, `signer_key_file`,
  `signer_public_key_sha256`, `github_ca_file`, and
  `github_ca_bundle_sha256`. The read-only flag
  `--allow-github-repository-catalog` and that configuration must both be
  present, or both absent. Default startup exposes no route or panel.

`--check-config` verifies only local inputs and pins and makes no GitHub calls.
Startup constructs the bounded reader without using the signer against
GitHub. An operator clicks **Load repository catalog** or **Review repository**
to make a scoped read; the dedicated issuer verifies the exact installation
and owner before requesting a Metadata-read-only credential, as described
in [the catalog issuer](github-app-catalog-issuer.md). Use an approved
disposable GitHub App to qualify actual GitHub response behavior separately.
Passing local mocks does not show that any App or installed catalog is live.

The API accepts only GET, an admin read bearer (not a management credential),
and a canonical decimal ID path for details. IDs are transmitted as decimal
strings to preserve full integer precision in the browser. Responses are
bounded by the fixed catalog limits, the admin listener's request deadline,
and a bounded response size. If reads fail or the evidence is incomplete,
the catalog is unavailable; it is not reported as an empty healthy list.

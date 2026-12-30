# Opt-in GitHub repository catalog

One dedicated GitHub App installation can list multiple private repositories
owned by **one personal account or one organization**. The commissioning
gateway uses it for discovery only. GARM registration, workflow observation
and writer approvals retain their separate credentials and permissions.

## Install once

1. In the owning account’s GitHub developer settings, register a private
   GitHub App for this account only. Keep only repository Metadata read
   permission. Disable webhooks for this on-demand reader.
2. Use [Install App](https://docs.github.com/en/apps/using-github-apps/installing-your-own-github-app)
   for that account. Choose **Only select repositories**, select the intended
   repositories and install. An all-repository grant or additional permissions
   cause the reader to refuse the installation.
3. Record the numeric App ID from the App settings and installation ID from
   the installation configuration URL. Independently verify the numeric
   account ID and type against the installation account. The client ID,
   account login and GARM UUID cannot substitute for these numbers.
   Generate a dedicated App key and transfer it through approved private custody.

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
GitHub. An operator clicks **Load repository catalog**, **Check and add selected** or **Review repository**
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

## Commission each selected repository

1. Validate the existing private gateway configuration locally with
   `capacity-gateway --config "$GATEWAY_CONFIG" --allow-github-repository-catalog --check-config`.
   Include other required deployment flags. Keep the catalog flag on the
   commissioning gateway when enabled. The active writer uses a separate
   console. If the catalog is missing, check the listener, configuration
   and flag on the gateway.
2. Connect with the gateway admin read credential. Open **Repository catalog**
   → **Load repository catalog**. Search, tick multiple repositories and choose
   **Check and add selected**. The console checks each identity in turn and
   excludes changed, archived or disabled repositories. For individual details,
   select a row, **Review repository**, verify owner and repository IDs, then
   **Add to onboarding checklist**.
   **Save or resume onboarding plan** encrypts the identifiers and prior handoff
   targets for seven days with a separate passphrase. Use a private browser
   profile. Resuming reads current App access for each identity. Enter a
   management token only for fresh handoff status reads. Without it, every
   former link is historical. Saving again retains the prior handoff target
   and UUID as private lookup hints for unchanged identities. A status read
   must match the original registration and the current App identity. The
   console allows 30 seconds of clock difference around the request and a
   maximum observation age of two minutes, including time spent reading the
   other rows. Recheck older links in Servers. Renamed or transferred rows
   need fresh review.
   No approval is restored. Re-saving retains unavailable identities unless
   explicitly excluded. Use discard to remove this console's saved copy.
   Older fingerprint-only exports can still be matched for review.
3. Verify current access and the exact registration in stock GARM. If new,
   register through GARM with its approved credential and retain the returned
   UUID. Stock v0.2.2 cannot issue the immutable request-keyed receipt needed
   for automatic registration. Never infer a binding from a name or paste a
   UUID as proof.
4. In **Servers**, inspect the commissioned setup target and review **Stock
   GARM repository handoff**. Verify the GitHub IDs, registration and credential.
   Confirm the reviewed link or choose **Check verified repository link**.
   Each matching receipt adds its GARM UUID to the checklist. Both numeric
   IDs and the exact owner and repository names must match.
   Stage a disabled pool per approved route with guarded minimum idle zero.
   Retain original receipts. For new servers review authenticated inventory,
   headroom and disabled enrollment before assigning a budget.
5. Follow the [writer runbook](../deploy/guarded-dir/OPERATOR_RUNBOOK.md)
   for independent host, workflow and pool approvals. In the active writer
   open **Repositories → Commissioned pools → Load available enrollments**.
   Check the staged IDs and shared group, select an approved size, then
   review and confirm with the separate management credential. Repeat per route.
   New capacity starts paused. Verify fresh inventory and first-birth evidence
   before reviewing placement limits. A checklist entry grants no capacity.
6. In **Scaling groups**, choose the group and servers. When this console
   has both the checklist and saved linked pools, use **Assign selected pools
   to this draft group**. This includes current pools only. A conflicting
   membership or missing receipt blocks bulk assignment. A separate writer
   receives no browser selection. There, compare the verified UUIDs and
   select the corresponding pools under the commissioned parent.
7. Configure shared ceilings, repository and pool caps, priorities and
   fairness weights. Review the draft and save with the management credential.
   Removing an entry preserves its bulk assignment but blocks saving until
   you uncheck the affected pool. Verify the link before reassigning. Reload
   policy to discard edits. On the active writer, **Load commissioned pools**
   and review each eligible pool before enabling placements. Follow the
   native GARM handoff shown for first-generation capacity. Confirm readiness
   and inspect queued work and charges on the overview.

## Change or remove access

Use [GitHub installation settings](https://docs.github.com/en/apps/using-github-apps/reviewing-and-modifying-installed-github-apps)
to configure repository access. Save changes and refresh the catalog.
For a replacement installation or key, independently verify and update
the corresponding IDs, files and pins, repeat the local check and reload
the gateway through the approved deployment process.

For planned removal, pause placements, drain including registered idle
runners, and retain readers through authoritative reconciliation. Review
detachment for each affected pool, check surviving routes, then manage native
removal in GARM and remove GitHub access. Unexpected loss of access, a
missing row or an unavailable read never releases a charge. Restore reviewed
access or escalate for reconciliation before continuing.

### Rehearse installation replacement

Open Repository catalog and expand **Rehearse installation replacement offline**.
The editable fixture contains two fictional accounts with the same visible
repository name. Compare the current and candidate catalogs, then cancel.
No registration request or checklist update occurs. Only a matching immutable
owner and repository can carry discovery intent forward. Historical counts
stay on the original ID. A proposal never restores approval.

For the first original, change the fixture revision without changing the
four evidence versions. Compare again to inspect the first expired check.
Export one redacted JSON receipt per original. The second operator needs
the same fixture revision and must independently associate the receipt
with the intended review. The receipt contains no repository reference
and cannot act as a registration or writer credential.

Key each evidence set by the original immutable repository ID. Each export
contains the original checks and a separate candidate view. The proposed
view retains the original registration, route and workflow history even
when discovery is held. Renames require fresh review. Transfers, archive,
disablement and removal hold discovery. Newly visible repositories have
no original receipt and need their own onboarding review.

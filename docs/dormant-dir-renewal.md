# Renewing a dormant DIR pair

This procedure covers [#1033](https://github.com/ShortCipher5/garm-capacity-controller/issues/1033).
Keep the site stopped. Qualification and independent approval are still pending.
Keep all plans, certificates, receipts, configuration and site evidence private.

## Choose the operation

* For a planned **writer-only** rotation with valid operator and writer TLS, pause
  grants, reconcile originals and use the existing [prepare and commit
  handover](tier1-production-writer.md#4-operator-visibility-and-controls)
  with the exact next server DER fingerprint and a fresh request ID. Stop the
  old writer, advance all generation pins and read back the new authority
  before any separate decision to resume. That changes the writer authority.
  It leaves the original activation, birth and client roles unchanged.
* For **paired renewal**, the operator RPC requires a working mTLS channel.
  Activation replay requires byte-identical input. A new leaf using the same
  key changes the fingerprint. An archive stays disabled. The offline operation
  below is restricted to an activated generation-one, never-used prospective
  two-host group with revision-one policy, both hosts disabled, no reconciliation
  epoch and no pending handover. It works before or after expiry. It never
  signs certificates, changes the clock, alters an original row of enrollment
  history, removes a charge or starts a service.
* For a pair with both boots changed and only proved administrative edits,
  follow the separate [reboot procedure](rebooted-dir-renewal.md).
* For any other state, hold. Preserve the ledger and its independent fence.
  A previously used host, missing original, outstanding grant, operation,
  reservation, retirement or uncertainty about queue contents requires
  independent reconciliation. A fresh installation would require separate
  approval, a distinct lineage and proof of retirement or absence for **all**
  originals, including stock, host, custody and queue histories. Don't reset
  or promote an archive.

## Detect expiry

Use owner-only copies of the public PEMs. Supply a private JSON object mapping
unique opaque role aliases to file paths. Include every service and all trust
issuers. A bundle reports its earliest expiry. The aliases and timestamps
appear in the local journal. Use a separate inventory for each service account.

```sh
capacity-ledger tls-expiry --config "$INVENTORY" --warn-before 720h
```

Exit 0 means every supplied file is current outside the warning period.
Exit 1 reports a warning or an unreadable, invalid, future or expired entry.
Exit 2 means the inventory or options are invalid. Review omissions against
the service roster. This command checks dates only. The optional
[garm-tier1-tls-expiry timer](../deploy/guarded-dir/systemd/garm-tier1-tls-expiry.timer.template)
and [service](../deploy/guarded-dir/systemd/garm-tier1-tls-expiry.service.template)
run the check daily after separate installation. Monitor failed units locally.

## Prepare the private package

1. Independently fence the old writer, gateway, provisioners, replay routes
   and intake. Verify no queued or in-flight demand. Take a consistent SQLite
   backup with identity and checkpoints kept separately. Retain the original
   commissioning receipt, stock binary digest and reader pins. Record the
   current audit head and confirm this is the sole canonical writer volume.
2. Renew each leaf with its own service key. If a CA key is unavailable, use
   a separate replacement role CA. Preserve subject, issuer, constraints,
   usage and extensions, including SANs. The supported chains have one leaf
   and one direct self-signed CA, each in its own PEM. No intermediate or
   dual-purpose EKU. Keep a one-to-one issuer mapping. The plan records
   SHA-256 fingerprints of canonical SPKI for each service key and both
   issuer keys alongside the exact DER pins. The same CA may still serve
   multiple leaves in its original domain. Neither its old key nor its new
   key may cross domains or double as a service key. When the issuer key
   stays unchanged, retain its key identifiers exactly. A key match alone
   never authorizes replacement.
3. Create a private JSON package with the following fields. Files must be
   regular, owner-only and readable by the ledger operator. Transfer public
   certificate and configuration snapshots through the approved private
   channel. Never collect remote private keys.
   * `certificates` is an array. Each element has `role` and the four
     public PEM paths `previous`, `previous_ca`, `installed` and
     `installed_ca`. Include unchanged roles too. The global roles are
     `writer` (server), `gateway`, `allocator` and `operator` (clients).
     For **each** pool append a slash and its exact pool ID to each of
     `birth`, `owner-client`, `owner-server`, `provider`, `guardian`,
     `custody`, `observer` and `reader`. Owner-server, guardian and custody are
     servers. Observer is the commissioning client and reader is the independent
     inventory client. Each proof must use the corresponding installed leaf. Use `external-client/NAME` or
     `external-server/NAME` for additional distinct transport identities.
     External identities receive no ledger capabilities.
   * `installed_files` maps each role to an object with `previous` and
     `installed` paths for the old and proposed JSON role configurations.
     Use the actual service configuration for `writer` and `gateway`. For
     `birth/POOL` use that host's birth configuration. For `reader/POOL` use
     the inventory server configuration that pins the reader. Both original
     and proposed files are checked against their generation. Several roles
     may refer to one configuration. Include all dependent files under unique
     aliases. Keep PEM path names stable. Apply the exact
     old-to-new DER SHA-256 substitutions to pin fields, including provisioner
     lists. Advance writer generation pins from 1 to 2. The comparison rejects
     duplicate keys, stale recognized pins, new members, reordered lists,
     changes to routes, permissions, repository and workflow scope, and other
     edits. Independently verify that the snapshots cover the entire deployment.
   * `recipe` is the two-lane JSON object accepted by
     `prepare-dir-dormant-group`. Keep the original stock executable, source,
     host identity, boot, independent inventory endpoint and SPKI, native key,
     owner scope, controller, pool, repository and first request. Substitute
     the new birth and owner pins. Use dedicated observation credentials.
4. Optionally generate the candidate JSON files from the previous snapshots
   and the reviewed role certificates. Use the proposed recipe in the package.
   Draft mode ignores the installed JSON paths, reads the original files and
   emits a private object keyed by alias. It produces no authorization digest.
   Review the output and stage each value as its own file at the corresponding
   installed snapshot path. Keep all previous files intact.

```sh
umask 077
capacity-ledger dir-renewal --mode draft --source "$LEDGER" \
  --identity-file "$IDENTITY" --config "$PACKAGE" > "$DRAFTS"
```

5. Run the plan with output in a private directory. It performs no network
   observations. Compare the original activation, current authority, policy,
   audit head and every reported pin against independent records. Compare
   `next` with the proposed files and the retained stock and physical reader
   receipts. The generated effective activation is for review, never an
   input to a second activation. Repeating an unchanged plan gives the same
   digest. Any change invalidates approval.

```sh
umask 077
capacity-ledger dir-renewal --mode plan --source "$LEDGER" \
  --identity-file "$IDENTITY" --config "$PACKAGE" > "$PLAN"
```

## Authorize and commit

The trusted platform administrator controls the root filesystem separately
from the writer, outside its snapshot and restore domain. Use regular root-owned
0444 records under /etc, no symlinks, one lowercase hexadecimal value per
file. Provision them durably with no overwrite. The ledger service has no
permission to create or replace them.

1. Enroll the independent fence authority's raw Ed25519 public key as
   lowercase hex at `/etc/garm-tier1-fence-ed25519` from established
   independent custody. Retain this verification key for readback. Never
   accept a key from the request. **Repeat plan mode with the verifier in
   place before publishing approval.** Drafts and plans can be prepared
   before enrollment. Once present, the verifier must be distinct from
   every leaf and issuer key in both generations. Authorization always
   requires it. Compare the plan digest and both host reviews again.
   Earlier plans without the SPKI inventory require fresh review before
   approval. If a different digest is already published, stop and retain
   the fence. Never replace a permanent approval to force a match.
   The offline reviewer publishes the approved `plan_sha256` at
   `/etc/garm-tier1-renewal-LINEAGE`, substituting the exact ledger lineage.
   This blocks ordinary startup even from a pre-renewal snapshot on this
   platform. Keep the old binary and all other restore domains fenced.
2. Install the reviewed public material and configurations with intake still
   blocked. On each dedicated host, privately transfer its single
   `host_reviews[POOL].review` object from the plan. Compare the plan digest,
   lineage, original scope and proposed pins to independent records. With
   services stopped, run the first command as host root and compare its digest
   to `host_reviews[POOL].review_sha256`. Expect `installed` false initially.

```sh
capacity-dir-lane-birth renew-commission "$BIRTH_CONFIG" "$REVIEW"
```

3. The independent host custodian publishes that exact digest permanently at
   `/etc/garm-dir-renewal-POOL` on the corresponding host, using the pool UUID
   and the same root-only publishing procedure. Keep this record outside the
   journal restore domain. With the approval in place an original journal
   alone cannot serve. Append the successor and read back the same digest
   with `installed` true on each host.

```sh
capacity-dir-lane-birth renew-commission-apply "$BIRTH_CONFIG" "$REVIEW"
capacity-dir-lane-birth renew-commission "$BIRTH_CONFIG" "$REVIEW"
```

   The command checks current onboarding, native identity and boot, locks the
   host generation and reservation journals, and requires empty handoff and
   storage history. It preserves `prospective-host.json` and writes
   `prospective-renewal.json` once. Both commissioning and inventory verify
   the original, successor and platform digest. If interrupted, repeat the
   read-only command first. A partial pair, mismatch, leftover file or missing
   proof keeps the entire site fenced. Never delete a record to force progress.
   Only a confirmed absent successor permits completing the same approved
   operation. Keep older binaries fenced as they predate these records.

4. Re-read every actual file, confirm correct key ownership and challenge
   each role in isolation. Only the approved read endpoints may be available
   during observation. The independent signer must verify the whole installed
   set, an empty current queue and a durable fence against the reviewed head.
   Signing an operator-supplied assertion without those observations is unsafe.
   The signer provides a private JSON witness with the following fields in
   order, using lowercase SHA-256 hex and integer UTC Unix seconds.
   `plan_sha256`, `fence_receipt_sha256`, `empty_queue_receipt_sha256`,
   `verified_installation_sha256`, `observed_unix`, `signature_hex`.
   The installation digest is the plan's `installation_sha256`, computed as
   SHA-256 over compact Go JSON of the sorted alias map to pairs of previous
   and installed file SHA-256 strings. Sign the ASCII domain
   `dir-old-writer-fenced-empty-queue-installed/v1`, a single NUL byte and the
   compact Go JSON object with `signature_hex` set to the empty string. Insert
   the resulting Ed25519 signature as hex. No private signing key goes to the
   operator or ledger. The witness and all fresh observations must fit within
   30 seconds through commit.
5. Apply once. Only after authorization will the command contact the approved
   readers. It rechecks both hosts, boots, commissioning scopes, empty physical
   inventories and empty disabled stock, then rechecks the plan in the writer
   transaction. A failure or lost reply requires readback. Never retry a
   mutation solely because its result is missing.

```sh
capacity-ledger dir-renewal --mode apply --source "$LEDGER" \
  --identity-file "$IDENTITY" --config "$PACKAGE" --witness "$WITNESS" > "$RESULT"
capacity-ledger dir-renewal --mode readback --source "$LEDGER" \
  --identity-file "$IDENTITY" > "$READBACK"
```

6. Check the immutable receipt against the approved plan, generation 2,
   unchanged lineage and scope, new server pin and paused grants. Check the
   handover and audit sequence independently. If the commit is uncertain,
   keep all fences. Only after proving no commit may the independent signer
   issue a fresh witness for the same reviewed plan. Any mismatch stays held.
7. After verified readback the independent reviewer publishes the exact
   `receipt_sha256` at `/etc/garm-tier1-sealed-LINEAGE`. A missing seal
   prevents service startup. Preserve both records permanently. The seal
   protects this transition only. Independent continuing checkpoints remain
   necessary for later operations. No grant resume, host enablement, workflow
   dispatch or rollout is part of this procedure.

## Release evidence still required

Under separate [site authority](https://github.com/ShortCipher5/garm-capacity-controller/issues/904),
activate a disposable pair with short-lived credentials, allow real expiry and
show same-key and replaced-issuer renewals. Observe old peer refusal and new
peer success on restart. Include attempted issuer key reuse across roles,
reuse of a previous CA key in another domain and overlap with the fence key.
Record wrong scope, issuer, time, stale witness,
missing approval, outstanding work, partial installation, interrupted commit,
rollback and replay refusals. Verify continuous history and paused intake.
No installed result is claimed. Keep [#907](https://github.com/ShortCipher5/garm-capacity-controller/issues/907)
and [#948](https://github.com/ShortCipher5/garm-capacity-controller/issues/948)
scaling held. [#53](https://github.com/ShortCipher5/garm-capacity-controller/issues/53)
retains production and recovery approval.

## Optional signed certificate coverage

The original timer and CLI continue to accept unsigned PEM maps. The console
treats those arrays as unsigned and cannot use them to establish coverage.
To opt in, run the same timer with
`capacity-ledger tls-expiry --signed --config PRIVATE_REPORT_CONFIG --warn-before 720h`.
Grant the timer write access only to a dedicated owner-only report directory
using its service sandbox. No service is started by this change.

The private producer JSON has four keys.

* `inventory` contains `source` and an array `required`. Each entry has
  `name`, `service` and `issuer`. Use approved opaque aliases of up to
  48 lowercase letters, digits, underscores or hyphens beginning with a letter.
  Include every issuer by name. A root names itself. List each intermediate
  separately. Use up to 512 roles and 16 issuer links.
* `files` maps each role name to its owner-only public PEM file. Split bundles
  into one certificate per role. Missing entries remain visible.
* `seed_file` is the absolute owner-only file for a dedicated hex-encoded
  32-byte Ed25519 report seed, supplied separately by the custodian.
* `directory` is the absolute private directory for atomic publication of
  `certificate-health.v1.json`. The prior signed file suppresses repeated
  local warnings. New warnings exit 1, publication failures exit 2 and
  successful publication without changed warnings exits 0. Unchanged risks
  remain visible. An invalid prior report, changed signer or future record
  requires independent review. Use a fresh directory for an approved rotation.

Set `certificate_health` under the fleet dashboard or gateway admin configuration.
Give the reader its own approved `inventory`, the report `directory`, a pinned
`public_key_hex` and positive `max_age_seconds` (at most seven days) and
`warn_seconds` (at most 365 days). Both thresholds are whole seconds.
For a daily timer allow for jitter, for example 129600 seconds of freshness.
The dashboard needs only the report and public configuration. Keep the signing
seed and PEM inputs outside its custody. If accounts differ, the custodian
must deliver the signed file atomically to the reader's owner-only directory.

Use **Certificates** or the authenticated GET `/admin/api/v1/certificate-health`.
Review the signature, observation age, required roles and affected issuers.
Issuer checks verify the configured signing relationship. Check service trust,
pinning and generation independently. Follow the renewal procedure above.
To disable, remove the optional reader configuration and restore the original
timer invocation. No renewal, deployment or ledger change occurs in this flow.

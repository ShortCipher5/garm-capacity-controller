# Recovering a rebooted prospective pair

Keep all inputs and output private. This is an offline source procedure.
Installed qualification is outstanding under #1033 and custody under #904.

| Evidence | Decision |
| --- | --- |
| Valid live operator and writer, writer-only change | Use planned handover in the [existing guide](dormant-dir-renewal.md). |
| Matching boots, untouched disabled pair | Use ordinary dormant renewal with its original checks. |
| Both boots changed, exact generation-one pair, only proved policy edits | Review the reboot plan. No admission. |
| Missing custody, history gap, missing draft, missing original seal or reader pin | Hold even if all current lists are empty. |
| Work at any time including a released or retired original | Ineligible. Preserve the entire history and all charges. |
| Different boot, role, installation, receipt, authority or conflicting witnesses | Stop. No substitution or override. |
| Interrupted host install or writer transaction | Keep the independent fence. Read back the exact stage before proceeding. |

## Offline review

Follow the backup, key separation, file protection and independent fencing
rules in [the renewal guide](dormant-dir-renewal.md#prepare-the-private-package).
Protect the whole restore domain and all intake, including idle registrations.
Retain the old setup state and sealed journals. Supply the usual private
package plus a `reboot` object with these fields.

* `current_boots_by_pool` maps the two original pools to independently
  observed current boot UUIDs. Neither may be any former boot.
* `original_dormant_group` is the archived output of
  `prepare-dir-dormant-group`. Its digest, both seals, original disabled
  policy, reader endpoints, server keys and stock measurement must agree.
* `original_broker_drafts_by_operation` maps every broker replacement
  operation ID to its original submitted policy. Preserve omitted groups.
  Never reconstruct an absent submission from current settings.

Use `capacity-ledger dir-renewal` with `--source`, `--identity-file`,
`--config` and one explicit `--mode` below. Offline preflight needs only
the reboot object. A nonzero result is a hold.

1. **reboot-preflight** classifies up to 100,000 contiguous audit events
   and 64 operations. Compare the operation classes, digests and sequence
   with the independent history. Only same-scope pool enables, host edits
   and broker edits are eligible operations. Check original activation,
   migrations, administrative receipts, inventory and every refusal.
   A candidate still needs independent positive proof of zero work.
2. **reboot-draft** and **reboot-plan** use the normal private staging
   and review steps. Renew every leaf. Check all old and new issuer and
   service identities, generation, boots, recipe and host reviews. Publish
   the independent public key and approved plan floor as in the existing
   guide. Keep the receipt floor absent until verified commit.
3. **reboot-fence** with `--witness` uses the existing signed witness format
   without a post-barrier field. The independent authority must have
   verified the isolated installation, empty queue, stopped former writer
   and absence of alternate restore paths. This records the immutable
   plan and permit, pauses grants and fences generation one. Confirm
   `fenced_installation` on repeat preflight before host installation.
4. Verify current-boot onboarding and preserved mount and pool snapshots
   independently. A stale setup record requires separate reviewed birth-only
   setup. Never edit its boot field. Use the normal host approval steps
   with `reboot-commission` and `reboot-commission-apply` instead of
   `renew-commission`. Use each host's exact review and permanent digest.
   Read both back. Preserve the first seals. Keep only the approved read
   endpoints available.
5. **reboot-apply** takes an absent private `--witness` path. The first
   output line is a new durable barrier. Only now collect new evidence.
   An independent collector must atomically publish a second signed witness
   at that path. Allow at most 30 seconds from the barrier through commit.
   Account for whole-second timestamps. The ledger independently reads both
   commissioning services, both physical inventories and disabled stock.
   No reader response or prior challenge may be reused.
6. **readback** without config or witness returns the immutable receipt
   and effective authority. Compare the final output line and readback.
   A matching replay recovers the receipt. Supply every original and replacement
   public leaf and issuer from the reviewed plan. File order can change, but
   each role must occur once and its four certificate digests must still match.
   Use readback if the certificate files are unavailable. Confirm generation two, disabled
   hosts, no readiness and paused grants. Verify old credentials are refused
   in every role. Only after independent confirmation may the platform
   publish the receipt floor. This procedure never starts services.

## Independent witness contract

Use the [signed envelope and root records](dormant-dir-renewal.md#authorize-and-commit).
Use the same fence receipt, a fresh queue receipt and the exact installation
digest. Append `post_barrier` after the signature field before signing with
the signature blank. Use the field order and compact JSON encoding of
[RebootEvidence](../internal/admission/reboot_renewal_linux.go).
Each independent receipt must be distinct and retained outside the ledger.

* Copy the entire challenge into `barrier` and the reviewed
  `history_sha256`. Challenge every role and both hosts again against this
  barrier. Verify the writer, owners, birth services, custodians, readers,
  stock, operators, issuers and additional transports in isolation.
* For each pool include previous and current boots, the SHA-256 of the
  canonical original seal, the approved host review digest from installed
  readback and independent empty storage and handoff history receipts.
* Bind positive never-used findings for `stock`, `queues`, `originals`,
  `dispatches`, `grants`, `storage`, `retirements`, `writers`,
  `registrations` and `intake`. Inspect the full historical interval,
  all epochs and both hosts. Include one verified readback receipt per
  installed role. Hash each complete scoped, challenge-bound record.
  The signer attests to these findings. The ledger validates the signed
  manifest and local observations and cannot inspect external archives.
  Missing archives, disagreement or pending work prohibit signing.

After a timeout or uncertain result use readback first. If no commit is
independently confirmed, recheck the pinned stage, installed journals and
fence, then start another apply with a new path and new barrier. Keep all
floors and both writers stopped on any unresolved failure. Never reset,
restore over the canonical volume, patch pins or create a replacement
lineage. All independent observations, real expiry, interruption recovery,
former-credential rejection and paired restart remain installed evidence
requirements for #1033. No installed result is implied by this procedure.

## Offline review for #1033

The profile history must contain exactly the profiles captured by the two
birth enrollments. Each requires one creation audit record at its original
timestamp before the corresponding seal, with unchanged CPU, RAM and disk.
An additional profile, a later edit or missing creation evidence holds the
pair. Preserve the original ledger and escalate missing history to the
independent reviewer. Never patch the catalog or recreate a missing event.

The existing Go race workflow requires the renewal fixtures to report
individual passes. They cover public certificates, configuration changes,
paired enrollment, reboot history and intake, host approvals and observer
identity. They do not measure installed custody or authorize a restart.
Retain the independent holds in #904, #948 and #53.

# Staged release review

Open **Staged upgrade review** from management or the site rollout record. This is a signed evidence journal. It has no installation, fencing, restoration, provisioning or intake action. #904 and the applicable backend owners still qualify releases. Only #53 can approve deployment. Keep #1047, #1031, #948 and #892 visible.

## Inventory and order

Physical upgrade review supports at most 16 configured hosts because every host needs evidence from one current maintenance handoff. Larger fleets must stop before planning a physical stage. Sequential handoffs cannot be combined across epochs.

Use a separate cohort digest for each exact site, backend, host set, mode and topology. The management GET shows the writer build when available, schema version, authority digest, generation, readiness cutoff, charged slots and latest verified recovery digest. Inspect the full manifest under Backups. Do not assume that a declared artifact digest matches the running build.

Fill each component row with current and proposed SHA-256 digests of immutable version evidence, capability lists before and after, compatibility, proof digest and irreversible flag. Use `same` for unchanged artifacts, `unknown` when evidence is missing, `mixed` only with specific old/new coexistence evidence, and `offline` for exclusive cutover. Declare records an unverified inventory even if versions are missing. A declaration cannot advance. Plan creates a separate verified baseline.

The proposed order is protocol, schema, writer, gateway, controller, allocator, provisioner, observer, GARM, Incus, image, runner and UI. Skip unchanged components. Require reviewed compatibility for every intermediate combination. A schema change, offline dependency or irreversible migration collapses changes into one isolated cohort cutover with no mixed service. Require forward repair for schema and irreversible changes. Roll back reversible cohorts in reverse order only while compatibility evidence remains valid. Check the old release assets, existing receipts and pending operations. Keep changed boots fenced. Never bring up a restored writer or overwrite positions from a backup. Resolve later operations and keep uncertain resources charged.

## Separate custody

Pin distinct independently controlled Ed25519 public keys as lowercase hexadecimal values for `upgrade-observer` and `upgrade-reviewer` in `fleet_dashboard.evidence_keys`. Keep signing tools and private keys outside the writer. Each preview exposes the observation challenge (Witness) and approval challenge (Review). Export after rechecking the gate. The observer must independently verify the exact current readback and candidate artifacts. The release reviewer must confirm the cohort, proof digests, dependencies, qualification owners, invalidations, recovery point, service impact and independent operational approvals. Each custodian signs only their own ASCII hexadecimal challenge. Return lowercase hexadecimal signatures. Verify challenge contents against the canonical arrays in [the planner](../internal/admission/upgrade_linux.go), serialized with Go JSON field order, compact encoding and sorted map keys. Neither signature on its own advances the journal.

Use a complete equal-duration observation window of 60 through 86400 seconds ending within five minutes. Record service counts (Healthy and Expected), queue depth, p95 waiting seconds, errors and runner turnover count for that window. Include every observed digest, the authority pin, counts of registered idle and running runners and the digest of the independent evidence. Complete attests every counter is measured. Leave it false for a missing source. Never substitute zero. An observation after a hold must be newer than the durable receipt.

* Plan records the baseline. Hold records independent permission to move to **awaiting readback** for the indicated stage. Neither records installation. Use the separately approved owner process.
* Receipt requires exact observed target digests and unchanged remaining versions. Check the comparison to baseline. A smaller healthy count, more errors or queued work, longer tail, falling turnover or incomparable window stops advancement. A changed authority, stale evidence, missing consistent backup or unverified inventory blocks progress.
* For every physical stage, including exclusive cutovers, require paused grants, fresh complete stock and host observations, verified maintenance handoff, no charges, no running work and no idle registrations. A stopped creator alone cannot drain a fleet. A UI-only mixed release still needs valid custody, current inventory and capacity headroom.
* Stop requires no external signer. A stopped in-flight stage becomes interrupted. On restart read the current record first. Resolve only by a signed target receipt or signed unchanged inventory. Both end the interrupted plan. Partial or unknown mixed inventory stays interrupted. Record a new plan from the verified state. A lost response requires reading the latest operation and version before further review. Neither completion nor rollback enables intake.

## Synthetic examples

|Cohort change|Retain for comparison|Renew and disposition|
|---|---|---|
|Only UI bundle, supported mixed window|Physical installation, turnover, measurement, storage and recovery observations|UI reviewer verifies display, access, deep links and revocation. Hold and confirm the exact new bundle.|
|Writer and schema change|Prior records only as historical baselines|Exclusive outage. Renew installation, role visibility, turnover, concurrency, measurement and disabled recovery. Preserve the pre-cutover recovery digest. Use forward repair.|
|Incus change without compatibility proof|Unchanged observer and display evidence for the same cohort|Block. Host, workflow, capacity and recovery owners must renew their evidence. ZFS requires independent qualification regardless of DIR results.|
|Interrupted runner change|Unchanged UI and storage evidence|Keep the last signed inventory and recovery digest. A restart with no readback stays interrupted. With five services healthy out of five but p95 rising from 20 to 38 seconds and two extra errors, the receipt records the regression and stops. Renew turnover and measurement.|

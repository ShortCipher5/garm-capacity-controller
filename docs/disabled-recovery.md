# Disabled recovery review

For #977 and #1021, first verify the provenance and digests of both
artifacts with the recovery owner. Keep all execution paths fenced.
Use the [rollback procedure](../deploy/guarded-dir/OPERATOR_RUNBOOK.md#upgrade-recovery-rehearsal-and-rollback)
for its original custody and export requirements. Never copy an open main
database file. Never provide an identity file to a restore.

On an isolated Linux machine, use a restored, disabled database and a
**separate later online backup of the original ledger**. Do not use a
second export of the restore. Both files and parent directories must be
private and owned by the reviewer. The comparison opens only finalized v32
or v33 artifacts in query-only transactions. It checks SQLite integrity,
foreign keys, disabled lineage, backup and restore markers, the common
source audit prefix and archive chronology. Invalid inputs stop the review.

```sh
umask 077
capacity-ledger compare-recovery --source disabled.db --later later.db
```

Omit `--later` if that record is unavailable. Every restored operation then
stays unverified. A later archive is historical too. Neither artifact
establishes current writer status, physical absence or the last external
side effect. Compare the last source audit and archive creation times
separately. Changes during export may fall outside the snapshot.

The report uses private ledger-scoped fingerprints. Operations include
reservations, cancellations and DIR lanes. A lane and its consumed
reservation can describe the same runner. Read the global allocation for
each snapshot instead of adding records. Independently reconcile unlinked
inventory, broker grants, backing storage, queued execution, signed
original receipts and host journals. A linked resource keeps an otherwise
matching release unverified. A changed release requires inspection of its
original and absence proof. Retain every uncertain charge and never infer
absence from age or a missing row.

## Isolated example and review record

Build `./cmd/capacity-sim` and `./cmd/capacity-ledger` on Linux with CGO.
The example creates a new private directory, bootstraps only a synthetic
offline ledger, takes a consistent backup, changes one observation, adds a
reservation, exports again and restores the first backup to a new file.

```sh
capacity-sim --recovery-example rehearsal
capacity-ledger compare-recovery --source rehearsal/disabled.db --later rehearsal/later.db
```

Observed on source based on db0e3747 with the comparison changes, in an
isolated container without networking on 2026-12-26. Archive creation
times were 20:26:20.852321143Z and 20:26:20.920644880Z. Source sequence
37 carried two runners, 2,000 CPU millis and 4,096 MiB. Sequence 39
carried three runners, 3,000 CPU millis and 6,144 MiB. Both showed zero
unlinked inventory. The oldest unresolved event was 20:26:20.799747629Z.

| Expected case | Observed count and classification | Decision and owner |
| --- | --- | --- |
| Creating at both points | 1 unverified | Host and writer operators retain the charge and locate the original |
| Creating became unknown | 1 changed | Writer operator retires the obsolete observation and resolves the original without retry |
| Undispatched cancellation at both points | 1 reconciled | Recovery reviewer retains the historical cancellation and forbids replay |
| New reservation absent from restore | 1 missing | Writer operator preserves the later charge and checks all newer operations |

Database recovery succeeded. Writer status was unknown and resume
authorization was false. The example establishes neither a physical
retirement nor installed recovery. A successful report has no activation,
release or service control. Only #53 can decide deployment.

## Second operator exercise for #1023

Give the independent reviewer the two disabled **synthetic** files in
private storage with their separately recorded digests, the build
revision, rollback runbook and earlier inventory through sequence 37.
Withhold the worked outcome until the reviewer records a decision. Use
a newly generated directory for the repeat. No live access is needed.

Start timing when the reviewer receives the materials. Record the first
correct hold or escalation separately from completion of the disabled
reconciliation. Ask for the oldest uncertain original and the obsolete
observation, the change in retained capacity and who can resolve each gap.
Stop only after the reviewer records writer fencing, current ownership,
complete post-barrier inventory and independent authority as outstanding.
Record mistakes and revise the confusing steps before the repeat.

| Evidence | First review | Repeat review |
| --- | --- | --- |
| Independent reviewer, revision and artifact digests | Pending | Pending |
| Time to hold or escalate | Unmeasured | Unmeasured |
| Time to reconciled disabled state and open exceptions | Unmeasured | Unmeasured |
| Misread steps and runbook changes | Pending | Pending |

G19 asks for measured disabled recovery before agreeing a service target.
Compare both elapsed times and unresolved decisions. There is no approved
numeric objective. Neither a local walkthrough nor an automated duration
is a second operator measurement.

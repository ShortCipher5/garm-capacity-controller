# Offline runner-size catalog review

Run the synthetic before/after comparison with the included fixture.

```sh
go run ./cmd/capacity-catalog-review < cmd/capacity-catalog-review/testdata/catalog.json
```

Capture the source commit, both catalog revisions, both proposal revisions,
report and any gaps. Verification remains deferred. The command only accepts
a local fixture on stdin (1 MiB maximum). It cannot change
[broker profile mappings](broker-profile-mappings.md) or start a sizing trial.

Each immutable definition uses a unique team/name@revision key. The fixture
author supplies the synthetic team permissions of each repository. The report
is for a reviewer allowed to see the full fixture. An individual workflow
sees only permitted candidate IDs in its resolution. A missing or ambiguous
candidate causes a failed review and a nonzero exit after printing the report.
Resolve a collision by pinning a permitted full key. References include
possible matches conservatively. Acceptance covers name resolution only.

Use decimal quantities with explicit units. CPU takes core or m (millicores).
RAM and storage take MB, GB, MiB or GiB. The importer converts exactly, then
rounds up once to whole millicores or MiB. Thus 1.5core means 1500 millicores,
1GB means 954 MiB and 1GiB means 1024 MiB. WholeCoreCompatible warns when
a value cannot pass the existing whole-vCPU writer rule. The simulation does
not change that rule.

AgeDays counts from the end of the observation window, starting at zero.
Include older placements and workflow cadence to distinguish quarterly use
from inactivity. List incomplete day offsets in MissingDays. A usage result
of unused_in_window applies only to that sample. For deprecation, keep both
revisions in After during grace, list the old keys in Deprecating, set
GraceDays and update ElapsedDays. Review remaining workflows by repository.
Even past grace the command cannot release obligations or retire a size.

Each proposed size set must be a strict subset of After. A replay considers
each original placement independently against its historical Available
headroom, including the space used by that placement. Use finite amounts.
The selected authorized replacement covers every original dimension and
fits that headroom, minimizing CPU, then RAM, disk and ID. Inflated runs are
a subset of admitted runs. Additional resources cover only the increase.
Impossible runs stay separate. Historical held charges stay at their original
size even if a proposal removes their profile or the team loses access.
This comparison cannot establish concurrent feasibility or billed savings.

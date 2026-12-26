# Server setup, replacement and recurring maintenance

Review based on 4a5bb2a5, including the #981 dashboard and #982 disabled prospective host work. The examples below are isolated. No connection, adoption, installation or dispatch took place. Keep G08 and G17 decisions with #939, site evidence with #904 and #948, ZFS qualification with #892 and production approval with #53.

## Setup · #968 and #1014

| Fixture | Expected first incomplete prerequisite | Observed local review and next role |
| --- | --- | --- |
| Restricted inspection only | Inventory cannot establish placement | Saving a target suggests a probe only when its address, port, review and public key agree. No matching setup target leaves an infrastructure administrator handoff. |
| Fresh Debian 13 with systemd, supported candidate, Incus absent | Review the exact recipe | Installation requires a separate setup credential and unexpired review. A missing bridge dependency goes to its own preview. Missing monitor remains an independent commissioning task. |
| Existing operator-managed daemon and DIR pool | Keep existing services and data | Configured state withholds the installation action. Verify the same daemon via the private connector, discover its storage and check the original disabled enrollment before another change. |
| Existing host, incompatible daemon or platform | Preserve and escalate | The unsupported state offers no package application. The administrator resolves compatibility and inspects again. A ZFS target needs independent site review. |
| Interruption after inventory and a manual change | Inspect again, compare current categories | Changing missing to configured and unknown to DIR returned Incus and Backend as changed. Monitor remained missing. No package replay. A changed target revision invalidates the old review. |
| Interrupted installation | Resolve the original attempt | The last eight journal rows are bounded display history. An older unresolved operation still holds. Following the same digest reads status only. A verified connector still requires disabled enrollment and activation review. |

These observations combine the local dependency comparison and a source walkthrough of the guarded controls. The inspection comparison lasts for the mounted view. After restart the local journal and an authenticated inspection take precedence. Verify host pin, recipe, inventory identity, monitor adoption, storage and final placement separately.

## Worksheet · #969 and #1013

Open **Servers → Compare reserves and commissioned slots**. As in #997, small, medium and heavy consume 1, 2 and 4 cores with 2 GiB RAM and 4 GiB disk per core. Each consumes one slot. Resource vectors below use mCPU, MiB RAM, MiB disk and slots.

| Inventory | Atlas | Birch |
| --- | --- | --- |
| Detected | 4000 / 12288 / 32768 | 12000 / 16384 / 98304 |
| Outside budget | 0 / 4096 / 16384 | 2000 / 4096 / 32768 |
| Reviewed budget | 4000 / 8192 / 16384 / 3 | 10000 / 12288 / 65536 / 8 |
| Existing usage charged once | 0 / 0 / 0 / 0 | 2000 / 4096 / 8192 / 1 |
| Remaining before extra reserve | 4000 / 8192 / 16384 / 3 | 8000 / 8192 / 57344 / 7 |
| Physical S / M / H | 3 / 2 / 1 | 4 / 2 / 1 |
| Independent route bounds | 3 / 2 / 0 | 3 / 2 / 1 |
| After reserving 2048 more MiB, limited by both | 3 / 1 / 0 | 3 / 1 / 0 |

Each row takes the minimum whole fit over dimensions. For Birch small runners before the change, min(8, 4, 14, 7) gives four, then the route bounds this at three. For Atlas heavy, the one physical fit has no commissioned route. After the change, one small and one medium together consume 3000 / 6144 / 12288 / 2. Neither host can spend that RAM a second time. Validate current shared ceilings separately.

The screenshots capture the actual worksheet component with synthetic observations. Both free-space measurements exceed remaining disk commitments. Free space caps the result separately to avoid double subtraction. A missing or ambiguous runner filesystem, stale reading, missing positive inventory, exhausted inodes or unbounded disk withholds the bounded estimate. A preview cannot enroll or activate a host.

![Atlas, four CPUs](host-0.png)

![Birch, twelve CPUs](host-1.png)

## Maintenance · #970 #971 #1015

For the interrupted two-host drain see the [event history and surviving routes](../repository-review.md#withdrawal-and-drain--967-970-1015). Model fresh Atlas and adopted Birch sharing Builders. After separate activation, pause Birch during a running job. Existing work remains charged. Atlas retains up to three small or one medium with the extra reserve and cannot take a heavy job. Idle registrations remain a separate drain exposure.

In **Compare recurring maintenance windows**, a synthetic four-Sunday trace ending before 8 November 2026 used half-hour small jobs starting together. A supplied the first job and B the second, with further jobs on A. Remaining interchangeable capacity is two. A second maintenance plan removes another slot in the second hour.

| UTC start | New York example | Weekly peaks | Predicted / latest | Seconds above available capacity in latest week |
| --- | --- | --- | --- | --- |
| 12:00 | 07:00 | 1, 1, 1, 1 | 1 / 1 | 0 |
| 13:00 | 08:00 | 2, 2, 2, 2 | 2 / 2 | 0 alone, 1800 combined |
| 14:00 | 09:00 | 3, 3, 3, 4 | 3 / 4 | 1800 |

Local time uses the browser zone. Earlier October Sundays in New York are an hour later at the same UTC time. The export retains offsets, comparable histories, overlap and stop conditions. Limiting the trace to the last seven jobs returned three unknown estimates. Prefer the first window only after reconciling missing demand, eligibility and originals. Nothing schedules maintenance.

## Replacement · #1016

Rehearse a four-slot original and a smaller two-slot candidate with 2000 / 4096 / 8192 remaining. The local model tried one medium, small and heavy in order. Only medium reserved projected space. With the failure switch on, zero were staged and all original obligations stayed on the old host. Independent fallback budgets exclude both hosts. Compare the enrollment, daemon pin, driver, pool, original jobs and retained preparations. A duplicate display name is irrelevant. A changed DIR to ZFS driver requires separate qualification before cutover.

A 30-minute single window exposes four configured slots for half an hour, or two slot-hours at risk. Staging keeps the original available, so the planned interruption is zero under the overlap assumption. The proposed replacement still loses two configured slots after cutover. A failure after retiring the original has no bounded recovery time. Defer retirement while any route, site evidence or original charge remains unresolved. Continue local planning only.

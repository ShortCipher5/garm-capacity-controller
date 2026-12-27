# Runner cost allocation worksheet

Use **Scheduling and lifecycle archive → Residency and ownership cost**.
Use one evidence source and one server at a time for the same UTC reporting
period. Enter the server's entire cost, three-letter currency, slots and
mCPU after reserves, and the percentage of expense attributable to system
reserve. Supply prices in currencies with two decimal places. Switching
host or currency clears the price. There is no fleet sum, exchange rate,
external billing or persistent configuration.

Each allocation is an alternative. Deduct system reserve once, multiply
remaining cents by closed occupied units divided by supplied units and
round down per row. Leave the difference visible. Split a closed charge
around execution and occupancy before pricing the remaining unknown phase.
Do not extrapolate an open hold. Overlapping phases of one original and
excess usage stop the affected allocation. A retry appears only in its
retry row. The success denominator includes successful retries.

## Two synthetic servers and three repositories for #979 and #1027

Worked from 2e93cfd0 with the cost changes. Use one day ending at the
archive read and express intervals as hours since the start. Each row
has a distinct request with one slot and the indicated reserved CPU.
Execution has matched start and completion. Other phases have explicit
endpoints. Both columns are USD. No currency conversion is involved.

| Server | Repository and outcome | Hours | mCPU | Slot cost | CPU cost |
| --- | --- | --- | ---: | ---: | ---: |
| H1 | A success | 0–6 | 2000 | 24 | 24 |
| H1 | A failed | 6–8 | 1000 | 8 | 4 |
| H1 | A successful retry | 8–10 | 1000 | 8 | 4 |
| H1 | B prepared | 10–14 | 1000 | 16 | 8 |
| H1 | B held | 14–16 | 1000 | 8 | 4 |
| H1 | B stock idle | 16–18 | 1000 | 8 | 4 |
| H1 | System reserve | full day | — | 48 | 48 |
| H1 | Remaining capacity | full day | — | 120 | 144 |
| **H1** | **2 slots, 4000 mCPU, 20% system reserve** | | | **240** | **240** |
| H2 | C failed | 0–2 | 2000 | 10 | 10 |
| H2 | C held | 2–4 | 1000 | 10 | 5 |
| H2 | A stock idle | 4–6 | 1000 | 10 | 5 |
| H2 | Remaining capacity | full day | — | 90 | 100 |
| **H2** | **1 slot, 2000 mCPU, no system reserve** | | | **120** | **120** |

H1 allocates 192 over 48 slot hours or 96 core hours. Its two successes
cost 120 each including all overhead, or 30 per useful hour. H2 spends
120 and has no defined rate per success. Keeping system reserve separate
gives A and B direct slot costs of 40 and 32. Distributing the 48 in that
ratio gives 66.66 and 53.33 with 120.01 unassigned. Using CPU gives 64
and 32 with 144 unassigned. Each column reconciles independently.

If B's four-hour preparation receipt disappears, H1's unexplained amount
rises by 16 or 8 respectively. Without complete coverage the remainder
is unobserved and actual unallocated spend is unknown. Treat it as
unallocated only with independent confirmation of complete history.
Compare [demand coverage](demand-coverage.md) for the same window before
drawing conclusions about capacity.

## Monthly writer chargeback

The worksheet above remains a separate retrospective calculation. With
policy documents enabled, a fleet operator can open `#budget-settings`
and review an estimated price book. Management authentication, a pinned
writer generation and a second request containing the returned review
digest are required. New versions apply from the commit onward. The first
approval starts coverage. Use a public source label without secrets.

```json
{
  "version": 1,
  "price_source": "example-rate-card",
  "currency": "USD",
  "utc_offset_minutes": 0,
  "allocation": "slot_hour",
  "price_valid_until": "2027-01-31T00:00:00Z",
  "host_micros_per_slot_hour": {"example-a": 2000000},
  "monthly_micros": {"group/builders": 3000000000},
  "warning_percent": 80,
  "enforce": false,
  "unknown_price": "report"
}
```

Replace example identifiers, dates and rates with reviewed values. The
currency and fixed UTC offset cannot change. Each currency unit contains
one million micros. Limits use repository/ID or group/ID for outer groups.
Missing and expired rates produce unknown amounts. Correct a superseded
version by copying it, setting correct_version to its operation ID and
changing only price source and rates. Every correction is append-only.
The latest correction for a period restates that period on the next read.
The price history and report revision let readers distinguish revisions.

The writer meters only occupied runner slots. Free or uncommissioned
slots carry no rate in this method. A prepared standby or registered idle
runner still occupies a slot. The open interval is also its financial
reservation. Charges follow the same deduplicated physical accounting
through preparation, transfer, grants and placement. Changes of owner,
phase or group close the old interval and start another in the same
transaction. A late immutable completion can restate execution portions
of the timeline. A failed retry appears once. Successful runs count
distinct observed run identities with a successful latest observed
attempt in the period. Unknown or conflicting job facts cannot produce
a successful outcome. Charges without workflow identity remain visible.

Use `#chargeback` or POST `/admin/api/v1/chargeback` with an optional
month in YYYY-MM form. Delegated repository owners and developers receive
only their own lines and budget, with host aliases. Group and repository
totals overlap. Sum only the individual lines. JSON includes the
rounding difference between line floors and a single upward rounding.
CSV uses the same lines in micros and quotes spreadsheet-active cells.
Monthly projections extrapolate the two observed half-period rates after
one full day of priced coverage from the month boundary. Unknown
exposure or a missing denominator suppresses the corresponding estimate.

Enforcement requires explicit review of enforce=true and
unknown_price=deny_growth, at least one limit and reliable rates covering
every host through month end. The active writer reserves remaining
slot-hours to the month boundary before commit and repeats freshness
checks afterward. Spend and outstanding exposure are rounded upward per
budget. An affected budget that cannot cover growth denies the whole
transaction. Continuing charges become exposure in the next month.
An external discovery is recorded even if over budget. No financial
decision authorizes retirement or stops existing work. No money is sent.

### Synthetic reconciliation

A slot at 2 units/hour runs from 23:30 to 00:30 across a month boundary.
The first month receives 1 unit. A group transfer at 00:15 assigns 0.50
to each group in month two. A failed 15-minute retry adds 0.50 and a
successful 30-minute retry adds 1. An unresolved half-hour hold adds 1
through the read instant. The repository lines total 3.50 for month two,
exactly the same as the fleet view filtered to that repository. If another
host has no price, its slot time remains unpriced and outside this subtotal.
A correction to 2.40 for the superseded rate restates the 1.75 hours
to 4.20. With one successful observed run that is 4.20 per success.
The hold remains charged and its future exposure is separate.

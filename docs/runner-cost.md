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

# Synthetic placement review

Run the offline comparison against a versioned fixture.

```sh
go run ./cmd/capacity-placement-study < cmd/capacity-placement-study/testdata/mixed.json
```

Capture the source commit, fixture revision, output and uncertainties together.
Execution and qualification remain deferred. This command has no live input,
writer, dispatch or retirement path. The only baseline is the deterministic
ID ordering of [first fit](durable-placement.md) on synthetic eligible hosts.
It cannot establish actual eligibility, installation readiness or permission.

Use a single synthetic pool, at most 16 hosts, 256 held charges and 128 jobs.
Resource vectors give millicores, MiB RAM, MiB disk and runners. All limits
are finite like the advisory broker. Zero disk here means no storage. Held
includes every unresolved runner once at its historical size, regardless of
age or compatibility. Allowed lists encode all mandatory job restrictions.
AcceptNew independently closes a host. Each step shows available global,
pool and host budgets before the choice, plus remaining heavy slots (null
when unrestricted). Fragmented means aggregate open host resources suffice,
but no compatible host has all four dimensions and both shared limits fit.
Heavy limits appear separately. No job completion is inferred.

Jobs arrive in ordered batches. The large_first alternative moves at most one
fitting large job forward up to three positions within a batch. WaitingLarge
lists structurally eligible jobs blocked through the replay horizon, whether
already blocked on arrival and the number of later small admissions. This is
finite exposure to starvation. It does not predict infinite waiting.

Spread and pack compare identical job sets, grouped by family, and list where
the heavy probe would still fit after each decision. Scores use integer basis
points. Load is the maximum occupied fraction across the four host dimensions.
Spread rewards free headroom and pack rewards occupancy, each weighted 50%.
Lower measured pressure contributes 40%. A preferred host adds 10%. Ties
use ascending ID. Removing the preference leaves feasibility fixed and shows
the recovered top choices and forgone neutral score. Rack and storage counts
are separate views of the same charges. Unknown domains stay unclassified.

Sensitivity perturbs one pressure measurement at a time by 50 basis points
either side of the first job's baseline, clipped to 0–10000. The optional
comparison keeps a feasible incumbent only within 25 score points of the
winner. Neither ranking nor hysteresis changes durable admission.

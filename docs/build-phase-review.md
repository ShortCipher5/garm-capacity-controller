# CI Health fixture comparison

Replay synthetic intervals with a Linux checkout and the pinned CGO dependencies.

```sh
go run ./cmd/capacity-build-study < cmd/capacity-build-study/example.json
```

The build study v1 wraps each anonymous run in CI Health attempt, job and step clocks. At d10bb61 the same job boundaries give total durations of 120, 90, 180, 70 and 110 seconds. Optional disjoint half-open setup and execution intervals now account for part or all of each total. Missing intervals leave uncovered seconds. Overlap or out-of-bounds timing rejects the fixture. No collection path, retained history format, queue policy or admission behavior changes.

Use up to 256 independent successful runs, 64 intervals and 32 synthetic host candidates per run in a single 128 KiB JSON object. Use positive numeric aliases for run, workflow, revision and profile, with CPU in millicores and RAM and disk in MiB. Leave cache evidence absent when unknown. Only an explicit miss is cold and only a successful restoration is warm. Keep logs, names, artifact keys and cache contents out of the input.

## Hand expectations for the archived fixture

* Run 3 has 60 uncovered seconds and no cache observation. It adds no miss. The first two runs match on workflow, revision, profile and all three size dimensions. Pair in ascending run order without replacement. Setup changes from 40 to 10 seconds and execution stays at 80. Partial phase pairs contribute only to total duration comparisons. Run 4 changes revision and run 5 changes CPU. Three observations remain unpaired.
* The designated cold baseline pays 10 seconds of boot and 120 of work per use. The proposed image pays 100 seconds of preparation and 25 for failed starts once per batch. Each successful use adds 20 of boot, 10 of setup and 70 of execution. Four uses lose five seconds and five save 25. This sensitivity assumes the same workload and no change to demand.
* Each host rank is a precomputed synthetic policy rank, lower first. Eligibility is mandatory. Only ties use matching artifact hints aged from zero to less than 600 seconds, then the lowest host alias. Missing candidates produce no choice, shown as zero. The supplied stale hint, lower-ranked host and ineligible host cannot win. Among four placed observations, peak host share rises from half to three quarters, a change of 2,500 basis points. A locality preference can increase concentration even when it improves setup.

These are expected results pending independent replay. The model cannot establish actual cache behavior, image reuse, site eligibility or assignment.

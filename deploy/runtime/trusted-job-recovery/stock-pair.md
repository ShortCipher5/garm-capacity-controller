# Observe the same queued GitHub job move through a one-slot stock GARM fixture

This operator-only witness is read-only. CI tests its decision logic with in-memory
fixtures; it does **not** run the live experiment in CI. It works alongside,
not instead of, the [provider acceptance matrix](../../../docs/stock-provider-shared-cap-qualification.md).

1. Use two authorized disposable GitHub repositories, one single-job workflow in
   each, different ordinary stock pools, zero idle runners, and distinct fixture
   labels. Record the exact stock GARM version, controller/provider image digests,
   Incus version and active provider configuration. Route both pools through the
   candidate plugin and its single shared budget of one. Independently configure
   a dedicated local Incus project named `garm-qual-…` with `limits.instances=1`.
   For a container-only project lacking that key, the exact pair
   `limits.containers=1` and `limits.virtual-machines=0` is accepted; one
   limit alone is not. Inventory still counts every instance without type filters.
   Do not use a production project. Only use this witness for a single host and
   an installation where the GitHub runner name equals its Incus instance name.
2. Make A hold its runner long enough for setup (e.g., three minutes); make B
   run long enough to observe (e.g., one minute). Trigger A once, then B once
   while A is running. Record each repository's exact-case name, run ID, run
   attempt and *job ID* from the jobs API. Do not restart, dispatch a replacement,
   rerun B, or manually retire A. Stock's normal retry is the subject of the test.
3. From the disposable Incus host, use Python 3.9+, a local `incus` CLI with
   inventory access, and an Actions-read token scoped to the two repositories,
   securely injected into `GARM_RECOVERY_ACTIONS_READ_TOKEN`. No token goes
   on the command line. Run before A finishes:

   ```sh
   python3 -B deploy/runtime/trusted-job-recovery/stock_pair.py \
     --project "$PROJECT" \
     --repo-a "$REPO_A" --run-a "$RUN_A" --attempt-a "$ATTEMPT_A" --job-a "$JOB_A" \
     --repo-b "$REPO_B" --run-b "$RUN_B" --attempt-b "$ATTEMPT_B" --job-b "$JOB_B" \
     --timeout 900 --interval 5 > stock-pair-observations.jsonl
   ```
4. Save the exit code and output. Exit 0 requires A running while the exact B is
   queued; A successful before B's execution start; that same B running on a
   distinct registration and physical UUID/generation; successful completion
   and an empty project. Each observed running phase brackets both GitHub reads
   with stable Incus inventory. Every inventory read checks the project cap
   and counts **all** project instances, not just running guests. Incomplete
   observation (including missing a short job) is not a pass. No configuration,
   credentials, full Incus records, or cloud-init contents are written to output.

**Limits:** Sampling can miss short-lived guests and changes between polls. The
GitHub/Incus name match plus incarnation is observational, not a signed binding
of a provider operation to a GitHub job. No number of sampled successes proves
a refusal by the plugin, absence of manual intervention, or exactly-once create.
Review the stock/provider request timeline (first B refused by the plugin with
no backend dispatch; stock retries on its own after A's proven retirement) and
complete backend create/delete event stream, including the two physical
identities, independently. An Incus cap rejection alone tests the wrong path.
The separate restart, lost ACK, prolonged saturation and turnover rows remain
required; this script cannot approve production, enable writes, or clean up.

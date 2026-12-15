# Manual installed A → B trial

**Blocked until provisioned.** The pilot owner must first resolve physical inventory reconciliation on **both** disposable hosts. A dashboard response, an earlier observation or a ledger edit cannot substitute. This repository supplies the coordinator and offline verifier. No approved private control service, signing authority or independent runner is provisioned by the workflow.

## Run

1. Once the prerequisites below are in place and the workflow is on protected main, open **Actions → Installed guarded DIR one-slot turnover → Run workflow**. Select main and enter the reviewed **installed** controller commit (40 lowercase hex digits). The coordinator checkout and installed build may differ.
2. The independent environment reviewer checks the selected checkout, installed revision, immutable build and private profile digest, then approves the run. Do not start a second run or re-run a job to resolve an ambiguous dispatch.
3. Read the summary and the SHA-256-bound `pair-receipt.json` artifact. **PASS** covers only these two new self-hosted runners, observed contention and both verified releases. **BLOCKED** means dispatch was not attempted. **FAIL** means a dispatch was attempted and the complete proof or cleanup was unavailable. Both non-pass results exit nonzero. A cancelled job, missing summary or missing artifact is inconclusive. Treat any unconfirmed cleanup or unresolved ownership as held. Check the case in the private journal and read back both GitHub attempts, writer charges, registrations and physical inventories before another trial. Never clear unknown resources by hand.

Keep the three-original `checkrelease --turnover` gate, the installed lost-ACK and restart/restore cases, #948 and #53 independent. No result here qualifies unattended replenishment or rollout.

## One-time approval

- Restrict the `installed-dir-pilot` environment to main with required independent review and no bypass. Restrict the existing independent Linux runner group to this trusted workflow on main. Reserve `garm-independent-qualification` exclusively for that coordinator. It must have neither workload label, no untrusted jobs, Python 3.11+, OpenSSL 3 and a private read-only evidence mount. No hosted fallback.
- Install the exact [paired workflow](../runtime/trusted-job-recovery/garm-stock-pair.yml.template) in the two approved private disposable repositories. Protect the lightweight `garm-qual-reviewed` tag against movement and ambiguous branch names. Only fresh pilot registrations can match the corresponding `garm-qual-pair-a` or `garm-qual-pair-b` label. Verify the test App installation and signed workflow_job deliveries cover exactly that pair. The App key stays with the private issuer.
- Build `go build -mod=readonly -o checkrelease ./qualification/guardeddir/checkrelease` with the pinned Go toolchain and CGO on the trusted build system. Independently pin its digest. Bind the [private control contract](../runtime/trusted-job-recovery/PAIR_CONTROL.md) and set environment variable `APPROVED_PROFILE_SHA256` in GitHub to the reviewed file digest. Re-review on any boot, identity or build change. Leave the environment closed unless the private service can guarantee cleanup even after coordinator loss.

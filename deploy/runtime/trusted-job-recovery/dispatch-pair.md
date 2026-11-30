# Run the two-repository turnover witness without hand-selecting jobs

This is an **opt-in integration driver**, not a workflow for this controller repository. Nothing runs in PR CI and nothing deploys to Menkent or Mumbai.

1. Start the isolated, reviewed stock GARM + candidate provider + Incus stack as in [stock-pair.md](stock-pair.md). Use a dedicated `garm-qual-…` project, hard-capped to one, and two repository pools in the same controller group with idle minimum zero. Assign the two pools unique labels `garm-qual-pair-a` and `garm-qual-pair-b`. Check that no org-level/shared runner or other runner has those labels. Do not target a production project or repo.
2. In **two separate private disposable non-fork repos** named `garm-qual-…`, copy `garm-stock-pair.yml.template` byte-for-byte to `.github/workflows/garm-stock-pair.yml` on their default branches. Enable Actions in both, then create an immutable/protected lightweight tag named `garm-qual-reviewed` at each reviewed SHA. Never move or delete it during the run. No checkout, third-party action, repo secret, production repo, or API credential is needed inside the jobs. The jobs only sleep for four minutes (A) or 90 seconds (B).
3. On the isolated Incus host inject **separate** short-lived repo-scoped credentials: `GARM_RECOVERY_ACTIONS_READ_TOKEN` (both fixture repositories: Actions read + Contents read + Metadata read) and `GARM_QUAL_DISPATCH_TOKEN` (only the two disposable repositories: Actions write). Neither needs admin. The script does not create repositories, configure runners, edit tags, retry POSTs, cancel, delete, or release capacity. Don't share the dispatch token with the service/guests.
4. With the stack idle and from this directory:

   ```sh
   python3 -B dispatch_pair.py --dispatch-two-disposable-jobs \
     --project "$PROJECT" \
     --repo-a "$REPO_A" --sha-a "$REVIEWED_SHA_A" \
     --repo-b "$REPO_B" --sha-b "$REVIEWED_SHA_B" > observations.jsonl
   ```

   Both workflows and refs must match before either dispatch. The driver emits a unique case ID to stderr, waits until A is running on the observed physical guest, dispatches B once, and hands both exact original jobs to the read-only witness. A missed/ambiguous response is inconclusive: look up the printed case ID on GitHub and let any already dispatched jobs complete. Never automatically retry a POST or remove holds to obtain a pass. Use dedicated repos; an unbounded/paginated API response fails closed.

**Result boundaries:** exit 0 is *observed* A→B turnover under the project hard cap on these specific jobs, not proof of an authoritative release receipt or continuous cap compliance. The driver does not inject a lost ACK or restart, synthesize a permit, or prove that the controller (rather than the Incus cap) denied B. Preserve the independent provider trace, ledger/restart recovery and native incarnation evidence specified in stock-pair.md before accepting the plugin. If the qualified release path does not exist, B should not run; a timeout is not a pass.

Offline unit controls (do not contact GitHub or Incus):
`python3 -B -m unittest -v test_dispatch_pair`.

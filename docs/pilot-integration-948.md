# Pilot integration note · #948

Base `5fa50997a7e111f7ca9b76cde5b915a95fa9227a` already contains #982 and #1029. Leave the pilot under CJ's control. This note records candidate behavior only.

**A · Narrow runtime corrections.** Review `work/pilot-successor-948` at `263a71e0262d13c65b905931a481265a0f10cdd0` against that base. Use the commits together in order. The broader branch already contains their production changes.

| Pilot | Fleet equivalent | Why it matters |
| --- | --- | --- |
| 4e9e2b9d | 733c8b02 | Preserve the last classified failure when the attempt limit is reached. |
| 8700b003 | a3bf2546 | Recognize an authenticated successor hold without exhausting reserve attempts. |
| 99d5cfbb | d28f5a95 | Stop an older held job stealing placement or a grant from the attached job, including on legacy single-lane birth routes. |
| 53998911 | 79878654 | Preserve attempts when the writer planning read fails before submission. |
| Tip | [Restart fixture](../internal/tier1writer/grant_restart_linux_test.go) | Replan three competing jobs after interruption. Test only. |

Fetch both branches and verify the reviewed tip, main ancestry and clean diff before integration. Choose one branch. Do not stack the equivalent corrections. Coordinate strict planning readers, gateway, provisioner and writer versions under the established pause procedure. Preserve all journals and outstanding charges. No schema migration, registration change or automatic policy update is involved in the runtime patch.

**B · Fleet management.** The full candidate adds per-host rollout guidance, observation age, interrupted setup guidance, third-server and withdrawal rehearsal, partial-evidence incident recovery and [optional capture](producers-983.md). Configure capture and restart the affected service only after separate review.

**C · Optional planning.** Workload pressure rankings and profile comparisons use available archive measurements. The broker's sole-fit option is exercised in code with overlapping groups. The active installation retains existing placement defaults.

**D · Separate authority.** First launch permits one original. For birth-only installations needing the in-place completion tool, review fleet commit `9ae17088` separately. Offline review helpers `8aa16132` and `4a4a85c5` are optional. Follow [the host-specific procedure](successor-handoff.md). No grant correction supplies standing approval. A previous exhaustion or uncertain write needs reconciliation before any retry.

**E · Installed evidence.** Retain the [seven rows](roadmap-938.md#seven-installed-checks-from-907) and [local boundaries](turnover-983.md). Record actual A1, B1 and A2 queue, runner, host, assignment, verified release and next admission under #948. Preserve failed and pending cases. Reuse applicable existing evidence. Keep #939, #904, #892 and #53 separate.

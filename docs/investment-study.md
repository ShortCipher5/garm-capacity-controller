# Self-hosted capacity decision

Run **Readiness and continuity → Compare a self-hosted purchase with
tuning** on the synthetic input in [investment-study.js](../web/src/investment-study.js).
This extends the [placement study](placement-study.md) at 8349c0ad. It
uses the same event replay and changes no active settings. For a real
review first compare [arrivals](demand-coverage.md), [standby](preparation-cost.md)
and [ownership expense](runner-cost.md) for the same day. Repeat through
release peaks and maintenance. Do not generalize these synthetic prices,
size samples or service targets to an installed fleet.

## Seven identical daily peaks

A, B and C have 49, 35 and 7 arrivals. S, M and H are the same sizes as in
the placement study. H0 serves 5,460 useful seconds in the baseline and
H1 serves 1,680. Withdraw H0 for the entire rerun. C can use only H0
unless H2 has matching authorization. The five-slot shared cap survives
every scenario. All synthetic completions succeed. The resize holds three
matched synthetic duration pairs constant with peak samples below S.
Confirm independent size safety, failures and throttling before using a
similar assumption elsewhere.

| Policy | Monthly USD | Normal worst wait A / B / C (s) | Loss of H0 worst wait (s) | Unserved C during outage |
| --- | ---: | --- | --- | ---: |
| Current 2/1/1 | 240 | 142 / 89 / 239 | 601 / 449 / unknown | 7 |
| Equal | 240 | 142 / 89 / 239 | 601 / 449 / unknown | 7 |
| Prefer B | 240 | 142 / 89 / 239 | 601 / 449 / unknown | 7 |
| Resize A from M to S | 240 | 96 / 68 / 178 | 361 / 248 / unknown | 7 |
| H2 after 120 s with matching routes | 360 | 135 / 128 / 117 | 255 / 209 / 178 | 0 |

With H2 available, A's ordinary median falls from 103 to 96 while B's
worst wait rises from 89 to 128. Count all repositories. The original
fleet has at least one spare physical slot in the ordinary peak but may
lack compatible space. Resize and H2 each reach the shared ceiling. In
the outage the extra host restores the lost 840 useful C seconds. It
does not remove the need to review the actual bottleneck.

## Decision and counterexamples for #978 and #1028

Keep the default decision at defer until sustained demand and independent
measurements are established. With the example's evidence assumption on,
a USD 400 budget, a 300-second maximum for **every** repository and equal
outage requirements, only the USD 360 option with approved routes meets
the target. Without H0-equivalent routes, H2 supplies zero usable
placements and all seven C requests remain unserved. A one-day delay
raises the first C wait to 86,397 seconds. Either case reverses the
recommendation. Without an outage target, retain current capacity for
300 seconds or review resizing for a 200-second target at USD 240.
Return all spending decisions to G11. No service level is inferred.

For the #947 continuity review, compare this host loss with the separate
[site loss](site-loss.md), [scoped upgrade](rollout-review.md) and
[disabled restore](disabled-recovery.md) records. A recovery copy cannot
supply replacement capacity. Keep #53, #892 and #904 decisions separate.

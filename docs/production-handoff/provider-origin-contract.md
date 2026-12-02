# Provider-origin evidence contract proposal (P0.1)

**Status:** qualification record and minimal upstream contract proposal. No activation, release authority, or write path is granted by this document. Tracks [#392](https://github.com/ShortCipher5/garm-capacity-controller/pull/392), [#440](https://github.com/ShortCipher5/garm-capacity-controller/pull/440) and [#434](https://github.com/ShortCipher5/garm-capacity-controller/pull/434).

## Exact pins under review

| Component | Pin | Where it is exercised |
| --- | --- | --- |
| Stock GARM | commit `154638445c3949c1958b01812f69d9a1e4d82684` (v0.2.1) | [management qualification](../../integration/garm-v0.2.1/management-test.sh) in CI (`pinned-garm-compat`) |
| Stock GARM | v0.2.2 tag (registration/write surface reviewed in [#431](https://github.com/ShortCipher5/garm-capacity-controller/pull/431)) | private stock-reader qualification, dashboard migration [#425](https://github.com/ShortCipher5/garm-capacity-controller/pull/425) |
| garm-provider-incus | reviewed source `d3cc787b39365df446f67f2b6e1e68a257ea29ab`; behavior tags v0.1.5/v0.1.6 | [stock scaling release boundary](../stock-scaling-release-boundary.md) |
| Incus daemon | v6.0.4 (`a99413afd0c742da3bba10eb4f75d639f9dbbd32`) | direct pinned observation [#426](https://github.com/ShortCipher5/garm-capacity-controller/pull/426) |
| GitHub runner | v2.323.0 (`d8b82f44a9ec0258904d5869ae683c31d5aac299`) | slot-reuse evidence findings |

A GARM image tag is not a provider pin: the v0.2.2 image resolves the latest provider release at tagged-image build time. Any installed-stack qualification must record the provider binary SHA-256 observed on the host, not the tag. This repository never executes a provider; see [integrations](../integrations.md).

## What the pinned stack can prove today

- The ledger can bind a charged allocation to the **original route-scoped Incus identity** (daemon key, project, instance UUID, generation, creation time) when the gateway itself collects the post-barrier inventory through the pinned read-only observation path. Schema 31 records that identity with the charged row.
- A same-name/different-incarnation turnover is detected and held: the conflicting row is permanently excluded from slot-reuse evidence and stays charged.
- Release-once tombstones, replay-without-credit, and the transactional classifier are implemented and tested offline.

## What the pinned stack cannot prove (the provider-origin join)

The one missing fact is an **authenticated join from a stock GARM allocation (and its create attempt) to the original immutable Incus incarnation**, established at allocation time by the provider that performed the create:

1. `garm-provider-incus` returns the instance **name** as the provider ID and does not export the Incus CREATE operation UUID or the original instance UUID/generation ([provider/util.go#L91-L102](https://github.com/cloudbase/garm-provider-incus/blob/d3cc787b39365df446f67f2b6e1e68a257ea29ab/provider/util.go#L91-L102), per [#434](https://github.com/ShortCipher5/garm-capacity-controller/pull/434)). GARM stores that name as the pool instance's provider ID; the immutable identity never reaches the GARM row.
2. GARM v0.2.1 selects the provider from the runner row and calls it by recorded provider ID, falling back to the runner name; the v0.1.1 external wrapper accepts both a successful command and a provider not-found exit ([pool.go#L1543-L1575](https://github.com/cloudbase/garm/blob/154638445c3949c1958b01812f69d9a1e4d82684/runner/pool/pool.go#L1543-L1575), [external.go#L134-L168](https://github.com/cloudbase/garm/blob/154638445c3949c1958b01812f69d9a1e4d82684/runner/providers/v0.1.1/external.go#L134-L168)). A cleanup row disappearing, a 404, or a "success" for an already-absent object is not original-teardown evidence.
3. Incus deletes and reads are name-addressed within a project; neither binds a teardown result to the original incarnation nor establishes disposition of its backing storage and processes ([instance_delete.go#L46-L101](https://github.com/lxc/incus/blob/a99413afd0c742da3bba10eb4f75d639f9dbbd32/cmd/incusd/instance_delete.go#L46-L101), [operations.go#L543-L569](https://github.com/lxc/incus/blob/a99413afd0c742da3bba10eb4f75d639f9dbbd32/cmd/incusd/operations.go#L543-L569)).
4. Natural one-job exhaustion still needs positive evidence for the exact job, post-job activity, and closure of late assignment/start/retry/reconnect ([JobDispatcher.cs#L201-L214](https://github.com/actions/runner/blob/d8b82f44a9ec0258904d5869ae683c31d5aac299/src/Runner.Listener/JobDispatcher.cs#L201-L214)).

Until fact (1) is supplied by a supported interface, a current name match, label set, successful independent GET, or provider not-found cannot establish that the observed instance is the original allocation. The slot-reuse source registry therefore stays empty for every stock source class and every stock scope classifies `unsupported_source`; charges are retained. This is the fail-closed answer, not a diagnostics gap to keep filling.

## Smallest supported provider-side contract change

The minimum additive change that closes fact (1) without forking GARM's lifecycle:

1. **Provider (garm-provider-incus):** after a successful create, return the instance's immutable identity — UUID, generation/creation timestamp, and the Incus CREATE operation UUID — through the external-provider protocol envelope. Today the envelope carries only the name; an additive envelope version keeps older GARMs compatible (unknown fields are ignored).
2. **GARM:** persist the provider-returned immutable identity on the pool-instance row it already maintains (provider connection info JSON, or a nullable column via migration). No behavioral change to create/delete/scale; the name remains the operational handle.
3. **Retirement evidence:** on delete, the provider returns the Incus DELETE operation UUID together with the instance UUID it operated on. The pair (create-op UUID, instance UUID/generation, delete-op UUID) under the enrolled daemon/project is the original-teardown receipt. The controller qualifies this as a `SlotReuseSourceClass` only after an isolated disposable-stack run records exact versions and the behavior above.

A narrower fallback if the envelope change is refused: an **explicitly bounded operating mode** where slot reuse is qualified only for instances the *controller itself* provisioned through its pinned JIT path (whose original identity the ledger already binds), with all stock-GARM-provisioned runners permanently out of scope for automatic release. That mode is honest but narrow: stock pools never qualify.

## Verification before any registration

- Disposable stock GARM (pinned commit) + pinned provider binary (recorded SHA-256) + Incus: create one runner; capture the GARM row and the provider-returned identity; delete it; capture the delete receipt; confirm the join binds to the original incarnation and that a same-name replacement is distinguishable.
- Only after that recorded run does a source class enter `qualifiedSlotReuseSources`. Until then, no release.

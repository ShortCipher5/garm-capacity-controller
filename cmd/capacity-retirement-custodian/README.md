# Retirement custodian

`capacity-retirement-custodian check PRIVATE_CONFIG` validates the private configuration and TLS material without opening the journal or a listener. `capacity-retirement-custodian serve PRIVATE_CONFIG` runs the explicitly commissioned Linux service on a literal loopback address. The TLS owner can submit spends. A separately enrolled reader can recover anchored receipts.

## Commissioning

Provision the private retirement journal and the monotonic head store on separate persistent devices with independent backup and restore lifecycles. Provision an owner-only durable receipt directory. Independently review the journal binding, head authority and lineage, both client SPKIs, and the genesis or current checkpoint applicable to the mode. The static service requires `pinned_head` to equal both current stores on startup.

## Guarded generation rotation

Commission one native keeper for the native owner and one storage keeper for the physical custodian. Each has its own server certificate, mutation client, receipt reader, journal and independent head device. The default-off disposable renderer produces the corresponding private `roles/native-keeper/keeper-lanes.json` and `roles/storage-keeper/keeper-lanes.json` for each host. Site commissioning must supply the independent stores and enroll the matching roles and devices.

The optional `generations` object contains `role` (`native` or `storage`) and `source`. The source pins the host, pool, group, repository, controller, immutable host handoff directory, fence endpoint, fence SPKI, fence reader TLS, and the writer's route-specific Ed25519 public key. In this mode `pinned_head` is the independently provisioned epoch-one genesis. Its journal and separately provisioned head store must agree on every restart.

Host birth publishes the signed original physical release before successor storage preparation. A keeper independently reads the currently fenced allocation. Both old stores must agree on the terminal head. The native keeper checks the exact retained original DELETE spend and attempt, and the storage keeper checks the separately verified storage checkpoint. The native successor binds the new owner's exact scope. Both keep the commissioned authority, lineage and transport owner. Successor stores are siblings of the original files on the same two devices; the independent device retains an immutable enrollment seal. A restart reopens the recorded successor checkpoint. A missing sealed file, conflicting receipt or divergent head holds the service for reconciliation.

The integration test exercises ordered signing, partial setup, exact replay, rejected successor substitutions and missing stores. To exercise the runtime device checks in that test, set `TMPDIR` to a directory on one persistent filesystem and `GARM_TEST_INDEPENDENT_RETIREMENT_HEAD_DIR` to a writable directory on a different persistent filesystem, then run `go test ./internal/writeranchor -run TestRetirementGenerationReceiptReplayAndIsolation -count=1`.

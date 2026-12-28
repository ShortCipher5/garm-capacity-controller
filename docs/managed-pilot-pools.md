# Two-repository pilot pool commissioning

Use only the disposable unpublished controller. Keep stock admin access
inside the supervisor. Do not send pool writes through the gateway or
general management transport.

After the [two route reviews](managed-initial-controller-urls.md), enroll
the App credential and both repositories. Confirm the App covers only the
two approved repositories. Activate the two distinct webhook secrets and
verify real signed delivery for each repository and rejection of unsigned
and wrong-repository requests. Keep dispatch stopped.

## Reviewed inputs

Use the same root-owned mode 0600 JSON file for both pool commands. Its
`Enrollment` value is the exact completed repository enrollment plan,
including the credential revision, sorted repositories, unpublished
boundary, controller UUID and successor passthrough generation. Its
`Pools` array has two entries in **A then B** order. Each entry contains

* `RepositoryID` matching the numeric GitHub repository ID for that slot
* `ProviderName` matching the installed external provider on that host
* `Image` and `Flavor` matching the reviewed DIR route
* `TemplateID` identifying a positive, existing stock Linux template

The installed provider names must be distinct and use the provider stage's
lowercase alphanumeric and hyphen syntax. For example, use `host-a` and
`host-b` if those names were commissioned. Slot order is independent of
numeric repository order. The fixed sole tags are `garm-qual-pair-a` and
`garm-qual-pair-b`. The plan cannot supply extra tags or request a shell,
custom provider options, warm idle, or a higher maximum.

## Order and holds

1. Run `capacity-managed-garm enroll-reviewed-disabled-pools pools.json`.
   Record the two verified stock UUIDs. Each Linux amd64 pool starts
   disabled with maximum one and minimum idle zero.
2. Use the dormant managed writer and prepare both DIR birth scopes and
   the dormant shared group. Configure shared cap one and zero warm idle.
   Complete the same-generation egress transition, activate the writer,
   gateway and host services, and verify the installed readiness preflight,
   allowlisted workflow IDs and empty ledger. These are operator gates.
   The pool commands check stock generation and inventory, and cannot
   attest writer readiness. Only durable writer admission enforces capacity.
3. With no jobs queued, run `capacity-managed-garm enable-reviewed-pools pools.json`.
   Each PUT changes only enabled to true. Verify both readbacks before any
   dispatch. The two stock writes are sequential and can partially succeed.
4. On any ambiguous result, hold dispatch, pause grants, inspect both pools
   and retain all supervisor-admin journals. Each phase has one exclusive
   attempt, individual original UUID acknowledgements, and a completion
   after both readbacks. Never remove markers, replay a mutation, infer an
   acknowledgement from a list, or release a charge from an empty inventory.
   Disabling creation alone does not drain existing runners.

For manual qualification retain real signed deliveries, unattended A1 → B
→ A2 turnover, zero overlap and final charges, retirement receipts, lost
acknowledgement and stale-restore results. Verify the observed archive and
consistent ledger backup with the [acceptance tools](../qualification/guardeddir/README.md).
Retain separate evidence for the third job and any gates outside the
verifier. No installed-pair coordinator, production authorization or live
qualification result follows from commissioning.

## Continue the retained, enrolled pilot after shutdown

Use this branch only after both original disabled acknowledgements and
completion, before activation, dispatch or any enable attempt. Keep the
original plan, three stopped containers, network, supervisor directory,
exchanged base configuration, sealed provider mount, DB with WAL, App
key, webhook secrets, writer ledger, identity and all journal files.
Keep independent custody of the writer and signer. Use private, absolute
paths in the commands below, a fresh private work directory per phase,
and `umask 077`. Preserve the disposable safety deadline. Stop on any
failed command, changed pin, ambiguous effect or unexpected workload.

Build the supervisor and host tools from the same reviewed revision.
Build `go build ./qualification/guardeddir/signroutes` separately on the
isolated review workstation. Keep its original signing key there.

### Prepare each runner host

Use site-bound generation-source files with the original controller,
repository and pool UUIDs. The disposable renderer produces examples
only. Keep the independent service accounts, protected media and role
keys separate. Do not put physical allocation fields in the owner file.

```sh
capacity-native-domain --render-dir-unit --dir-owner-config="$OWNER" > "$WORK/garm-dir-owner.service"
systemd-analyze verify "$WORK/garm-dir-owner.service"
install -o root -g root -m 0644 "$WORK/garm-dir-owner.service" /etc/systemd/system/garm-dir-owner.service
systemctl daemon-reload
capacity-dir-onboard setup-birth "$ONBOARD"
```

Review the default-off unit, enforce the measured profiles, and resolve
storage, UID, device, signer and custody holds. After independent approval
follow the [dedicated first-birth sequence](../deploy/guarded-dir/OPERATOR_RUNBOOK.md#start-an-unattended-deployment-with-no-staged-allocations).

```sh
capacity-dir-onboard setup-birth --apply "$ONBOARD"
capacity-dir-lane-birth check "$BIRTH"
capacity-dir-lane-provisioner check "$PROVISIONER"
capacity-dir-lane-birth inventory-check "$INVENTORY"
```

Retain the current boot commissioning record, start the approved observers
and commissioned services under their own units, and verify each empty
physical inventory. An unborn scope has no owner allocation, CA or live
fence yet. Preflight holds for missing live evidence are expected until
the writer reserves the first demand and the host publishes that generation.
Never provision a dummy generation to satisfy an installed gate.

### Restart the same unpublished boundary

With dispatch blocked and other admin operations excluded, leave the
gateway configuration unpublished. Use the original IDs from the boundary,
including the staged controller and ingress. Use the existing private
daemon context and internal network. Review the stock-only egress config
with a fresh expiry, no role routes and no expected generation.

```sh
capacity-stock-egress preflight-network "$STAGED"
docker start "$GARM_ID"
docker start "$CONTROLLER_ID"
docker start "$INGRESS_ID"
capacity-managed-garm inspect "$BOUNDARY"
capacity-stock-egress observe-boot-firewall "$BOOT"
# Independently verify and pin expected_boot_ruleset_sha256 in BOOT.
capacity-stock-egress --allow-disposable-stock-firewall-commissioning "$BOOT"
capacity-stock-egress observe-generation "$STAGED"
# Independently verify and pin expected_generation in the relay config.
capacity-stock-egress --allow-disposable-stock-egress "$STAGED_PINNED"
```

Run the last command under the reviewed supervisor. Keep that relay running.
Use its measured PID, executable SHA-256, exact config and config path
in the binding file. Run `capacity-stock-egress observe-listener "$BINDING"`
without `expected_listener`, then independently verify and set that pin.
Rebind the approved private and webhook routes to the measured generation,
without widening exposure. Recheck signed deliveries and negative probes.

### Review and finish continuation

With the v32 owner stopped and fenced, the independent ledger operator runs

```sh
capacity-ledger inspect-dormant-pilot --source "$LEDGER" --identity-file "$IDENTITY" > writer.json
```

The ledger must already match its independent identity and contain both
disabled host budgets and exact pool coordinates, with no workload history.
Keep it quiescent throughout review. Send the original observation directly
to the independent reviewer over the protected custody channel. Give the
supervisor the reviewed ledger lineage ID only. Set `MANAGED_WRITER` to
the original protected managed-writer configuration. Its existing v3 journal
must remain bound to this controller and contain no settings operations.
Restart the same read-only service under supervision with
`capacity-managed-writer "$MANAGED_WRITER"` for the stock observations.
Keep the original journal and lineage when installing reviewed role pins. For each phase prepare a new
root-owned 0600 plan on the supervisor. Set `PHASE=resume` and unset `TRANSITION_PIN` first. Use
`PHASE=enable` only at the later enablement gate.

```sh
python3 - "$POOLS" "$BINDING" "$LINEAGE" "$PHASE" "$PLAN" "${TRANSITION_PIN:-}" "$MANAGED_WRITER" <<'PY'
import json, sys
pools, binding, lineage, phase, plan, transition, config = sys.argv[1:]
if phase not in ("resume", "enable"):
    raise ValueError("unknown phase")
with open(config) as src:
    writer = json.load(src)
if writer.get("read_only") is not True:
    raise ValueError("read-only managed writer required")
with open(pools) as p, open(binding) as b, open(plan, "x") as out:
    json.dump(dict(Original=json.load(p), Relay=json.load(b),
                   Journal=writer["journal"], JournalLineage=writer["journal_lineage"],
                   LineageID=lineage, TransitionSHA256=transition, Enable=phase == "enable"), out)
PY
capacity-managed-garm inspect-enrolled-controller "$PLAN" > observation.json
```

`POOLS` is the original completed pool plan including its old generation.
The inspector authenticates the live successor and checks the retained DB
identity, history and disabled pair. It emits no grant. Independently check
the phase, original pair, plan, relay and gateway digests. On the isolated
workstation use the original signed URL review and three newly observed
`controller-url-current-{metadata,callback,webhook}-evidence.json` files
as in [route review](managed-initial-controller-urls.md), the exact
`observation.json` and independent `writer.json`. Use a clean directory.

```sh
signroutes enrolled "$REVIEWER_KEY" observation.json
```

Return only the signed review, detached signature, three evidence files
and writer observation. On the supervisor, with `ADMIN` set to the original
admin secret directory, stage those files from the protected transfer
directory. Leave all original URL and enrollment files intact.

```sh
pin=$(python3 -c 'import json; print(json.load(open("observation.json"))["PlanSHA256"])')
for file in review.json review.sig metadata-evidence.json callback-evidence.json webhook-evidence.json
do
  install -o root -g root -m 0600 "$TRANSFER/controller-url-current-$file" "$ADMIN/pilot-$pin-$file"
done
install -o root -g root -m 0600 "$TRANSFER/writer.json" "$ADMIN/pilot-$pin-writer.json"
capacity-managed-garm resume-enrolled-controller "$PLAN"
```

The approval lasts at most 15 minutes from the writer observation. Archive
expired input bundles separately before refreshing them. An interrupted
continuation with an intact intent and no completion can repeat only the
same plan with fresh checks. Completed recovery cannot replay. A subsequent
full pre-activation restart needs a new generation and review. Never delete
an attempt, claim, receipt or completion. Hold for independent reconciliation
on partial or uncertain writes, including a partial egress transition.

### Activate and review enablement separately

Prepare the measured runner size profile, empty inventory and authenticated
stock reader. Run the following once per route, then once per shared group,
using the [manual prospective variant](../deploy/guarded-dir/OPERATOR_RUNBOOK.md#start-an-unattended-deployment-with-no-staged-allocations).
Retain original receipts. Skip already completed steps.

```sh
capacity-ledger prepare-dir-birth-scope --check-config --config "$BIRTH_RECIPE"
capacity-ledger prepare-dir-birth-scope --source "$LEDGER" --identity-file "$IDENTITY" --config "$BIRTH_RECIPE" > "$BIRTH_RECEIPT"
# After both original receipts
capacity-ledger prepare-dir-dormant-group --source "$LEDGER" --identity-file "$IDENTITY" --config "$DORMANT_RECIPE" --allow-prospective-dormant-group > "$DORMANT_RECEIPT"
capacity-ledger backup --source "$LEDGER" --destination "$BACKUP"
```

Verify the consistent backup and independently reviewed activation file.
Keep the v32 owner fenced. Confirm both original birth scopes, shared cap
one, zero initial limits and zero warm idle. On the writer run

```sh
capacity-ledger migrate-tier1-active --source "$LEDGER" --identity-file "$IDENTITY"
capacity-ledger activate-tier1-active --source "$LEDGER" --identity-file "$IDENTITY" --activation "$ACTIVATION"
capacity-tier1-writer serve --allow-experimental-tier1-writer --allow-experimental-guarded-dir-writer --check-config --config "$WRITER"
```

For the same live generation, use the exact staged binding as `old` and the
approved writer, two owner and ingress routes as `new`. Preserve expiry and
all other fields. On the supervisor run

```sh
capacity-stock-egress observe-policy-transition "$TRANSITION"
# Independently verify and pin expected_transition.
capacity-stock-egress --allow-disposable-stock-policy-transition "$TRANSITION"
capacity-stock-egress observe-generation "$ACTIVE"
# Independently verify and pin expected_generation, then supervise the relay.
capacity-stock-egress --allow-disposable-stock-egress "$ACTIVE_PINNED"
```

Measure the new listener as above. Use that **active** binding in the new
plan. Start only the approved writer, gateway and enrolled services with
their reviewed pins. Publish the gateway configuration atomically. Verify
current boot, authenticated empty inventories, reconciliation barrier and
fresh post-barrier inventory, workflow allowlists and the shared policy.
Use the writer's scoped controls to enable the two hosts and set each
repository and pool maximum to one while keeping shared cap one. Verify
readiness independently. Keep dispatch and all other operators fenced.

```sh
capacity-tier1-writer pause --config "$OPERATOR"
capacity-tier1-writer status --config "$OPERATOR" --pilot-observation > writer.json
```

Keep grants paused. Repeat the plan, inspect, isolated review and staging
steps with `PHASE=enable`, `TRANSITION_PIN` set to the exact reviewed `expected_transition`, the same lineage, the new binding and fresh
writer status. Replace the final resume command with

```sh
capacity-managed-garm enable-enrolled-pools "$PLAN"
capacity-tier1-writer status --config "$OPERATOR"
```

The PUTs are sequential and one-shot. Verify both enabled readbacks, empty
stock, no unresolved operations, no grants or charges, and all independent
readiness gates before `capacity-tier1-writer resume --config "$OPERATOR"`.
Keep dispatch separately controlled under #948. The first authentic demand
must reserve through the canonical writer before physical birth. After a
real fenced handoff use each role's own credentials and service context.

```sh
capacity-dir-fence preflight "$FENCE"
capacity-dir-custodian preflight "$CUSTODY"
capacity-dir-exclusion-authority preflight "$EXCLUSION"
capacity-dir-intake-broker preflight "$INTAKE"
capacity-native-domain --check-dir-owner-config --dir-owner-config="$OWNER"
```

Inspect all holds and enforce installed readiness and acceptance separately.
An empty list, pause, timeout or restart never releases a charge. Preserve
every original through retirement and settlement.

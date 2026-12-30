# Isolated enrolled DIR gateway-only successor (#1128)

This is a pre-enable recovery operation for the two-repository, cap-one
qualification site only. It is not a rollout, writer handover, infrastructure
provisioner, stock restart, or pool enablement operation. Do not use it to
replace an active serving gateway. An eligible site has both original stock
pools disabled, no instances or jobs, the original sealed stock configuration
and database, the original ingress, and an independently verified active
writer whose grants remain durably paused.

## Original versus current identity

Retain all original enrollment plans, initial provider transition records,
initial controller URL review, credential/repository/pool receipts and the
managed settings journal. Never substitute a new gateway ID/image in those
historical inputs. The initial route reviewer public key remains the trust
anchor. Do not generate a new reviewer key for this operation.

Recover the same original stock daemon and original containers using the
existing independently authorized restart/site procedure if necessary (do not
recreate stock or ingress). Recover a fresh stock-only egress relay with the
original fixed source/target, independently measured actual topology and exact
firewall. The gateway config must **not exist** at
`controller-config/gateway.json`, and no pool enable attempt/acknowledgment,
controlled-restart intent, or foreign enrollment attempt may exist. Obtain a
fresh authenticated active writer status on the independent writer host using
`capacity-tier1-writer status -config <protected-operator-config> --pilot-observation`.
Do not open the active v33 ledger with a dormant inspector. Collect that output **directly from the authenticated original operator RPC**
as the independent reviewer, not via a supplied narrative or fixture. Save it
privately as `operator-status.json`. The original writer intentionally has
only prospective BirthScopes, so GuardedDirPools is empty before first birth;
do not manufacture promoted Scope rows. The new native read-only tool can run
on the original writer host without replacing/restarting the pinned writer:

    capacity-ledger inspect-paused-prospective-pilot --source <original-live-v33-db> --identity-file <original-independent-identity> --writer-status-file operator-status.json > writer.json

This uses a physically read-only current WAL view and requires the existing
WAL/SHM, matching independent lineage/physical database and identity file,
exact original activation, both prepared prospective BirthScopes, exact
unchanged sole committed operator pause operation, no owner/promoted scopes,
and zero native reservation/grant/dispatch/release/unknown history. The
authenticated status is **not authenticated by the file argument**: reviewer
must obtain it directly, correlate the actual original ledger paths/device/
inode with site evidence, and retain chain of custody. The exporter includes
the complete safe post-pause reconciliation suffix; the durable pause operation
sequence is stable even if ordinary reconciliation advances the global audit
sequence. Failed or missing complete observation is not positive live
qualification. The reviewer must also verify the three actual writer TLS role
leaf pins against the retained activation and installed writer (gateway
client, allocator client, writer server), not infer them from the rendered
gateway config.

Throughout the successor effect keep the writer's original operator signing
credentials under independent exclusive custody; no concurrent resume,
handover, policy edit or additional operator operation is authorized. The
reviewer must affirm control of this condition for the entire signed review
window. The root E supervisor does not obtain or use the remote operator key;
the explicit separately affirmed custody assertion is mandatory. If
exclusive operator custody cannot be established, do not proceed.

Prepare an independently reviewed successor image, pin its Docker image ID and
SHA256 of the actual gateway executable. On the same daemon, precreate a
**never-started** candidate with exactly the original gateway's command, user,
mounts, environment, namespaces and complete Docker Config/HostConfig
(except the image selector), no auto-remove and no restart policy. Preserve the
original gateway container record. The supervisor does not pull images,
create containers or copy files. No proxy, credential, owner role or private
key is added through the successor command. The reviewer must establish the
image build provenance and actual immutable ID before signing. Docker defaults
may change on recreate (especially hostname derived from the new ID). To
prepare an exact **create request only**, export the original root-daemon
container inspect into a private file, then render from the observed complete
Config and HostConfig rather than reconstructing flags:

    jq --arg candidate '<sha256:approved-image-id>'       '.[0] | (.Config | del(.Hostname)) + {Image:$candidate,HostConfig:.HostConfig}'       original-gateway-inspect.json > candidate-create.json

Docker rejects explicit hostname in `container:<id>` networking; omit only Hostname. The dormant Docker-generated hostname must equal the new candidate ID’s first 12 characters; on start Docker must inherit the exact original stock hostname and domainname. This preserves domainname, inherited labels, arguments,
environment, user, working directory and all HostConfig limits, namespace
mode and bind paths. Review both JSONs including no auto-restart, no auto-
remove, original read-only config mount, and no published ports. Submit the
create request only through the independently authorized root-owned daemon
using its local Unix socket and a distinct name (no start). Re-inspect the
created candidate; the supervisor will compare complete Config/HostConfig
other than Image and the precisely validated generated-to-inherited hostname transition. Moby 26 also defaults a nil OomKillDisable pointer to false on create. The supervisor accepts only the directly observed original null → candidate false default with both Memory values explicitly numeric zero, and hashes the actual candidate false. All other mismatches are rejected. The full-definition signature commits to the exact dormant hostname and verifies the exact inherited hostname after start. Never fabricate an inspect response
or remove a retained original. Names need not be reused.

## One-shot authorization

Use a root-owned 0600 plan with the following typed fields (illustrative,
replace placeholders from actual independent evidence):

- `Original`: the original `EnrolledControllerPlan`, enabled=false (omit
  false or supply `Enable: false`), with the historical `Original` pool
  enrollment unchanged, original boundary in `Relay.Config.Boundary`,
  fresh actual stock-only relay binding, unchanged `Journal`,
  `JournalLineage`, and `LineageID`.
- In `Original.PausedWriter` supply the exact active writer
  `AuthorityID`, `QualificationID`, `GroupID`, `Generation`,
  `PauseOperationSequence`, `LedgerDevice`, `LedgerInode`,
  `IdentityDevice`, `IdentityInode`, `ActivationSHA256`,
  `PauseOperationSHA256`, exact two `BirthReceiptSHA256`,
  `RepositoryNumericIDs`, `ProviderNames`, `ProviderClientLeaves`,
  `GatewayClientLeafSHA256`,
  `AllocatorClientLeafSHA256`, `WriterServerLeafSHA256`, and two
  `Hosts` and stock-UUID `Repositories`, in original pool slot order.
  `GatewaySuccessorSHA256`, `TransitionSHA256` and `WriterOnlyRoutes`
  are absent at this stage.
- `Candidate`: a complete copy of the original specification, changing
  **only** `ControllerID` and `ControllerImage`.
- `ExecutableSHA256`: verified candidate gateway binary digest.

Run `capacity-managed-garm inspect-gateway-successor <plan>` to export the
actual signed-input candidate observation. No Docker transition occurs in
inspect mode. It binds the original historical records, current stock and
ingress processes, authenticated stock UUID, managed journal identity, stock
inventory/history, exact complete Docker definitions and candidate image ID.

On the independent offline reviewer system, place the fresh writer exporter
output in `writer.json`; independently review the exact report and the image
artifact. Independently confirm exclusive operator credential custody and
prepare a private `custody.json` explicitly stating the exact hash of
`writer.json`, no concurrent operator writes, and the end of the custody
window (at least fifteen minutes after writer observation):

    {"WriterSHA256":"<sha256-of-exact-writer.json>","NoConcurrentWriterOperations":true,"HeldUntil":"<UTC-RFC3339-time>"}

The verifier never infers this assertion from a pause status. Only the
reviewer with actual custody authority can affirm it. Then run:

    signroutes gateway-successor <original-offline-reviewer-private-key> <observation.json>

Return only the signed review, detached signature and original canonical
writer exporter output to the existing root-owned supervisor-admin directory
as `native-gateway-successor-review.json`, `native-gateway-successor-review.sig`,
and `native-gateway-successor-writer.json` respectively. Preserve them
unchanged. Never transfer the private reviewer key. Reviews expire after at
most fifteen minutes from the writer observation. The operator may renew a
review before any intent exists; never overwrite journal evidence.

Run `capacity-managed-garm replace-gateway-successor <same-plan>` only after
separate owner authorization of the exact action. It locks the original
settings journal and provider transition, revalidates the review/live
inventory, journals the exclusive intent, then journals each pending effect
before dispatching exactly two Docker operations (stop original gateway,
start candidate). Acknowledgments require the actual state and retained
stock/ingress peers. It reauthenticates the same stock UUID, measures the
candidate executable, checks the retained DB inode/config/history, and writes
an immutable completion receipt before returning the `gateway_successor_sha256`.
The original stock and ingress share the exact same namespace and process
identities throughout. The measured stock-only firewall, bridge and address
policy must remain byte-identical throughout both effects. The original gateway remains stopped; the candidate
still waits for an absent configuration.

If any result is unknown or a pending/ack journal is incomplete, stop.
Never repeat the operation, infer a lost response, remove or edit journal
files, start both gateways, restore an old image automatically or invoke an
old generic restart. The new supervisor refuses both re-dispatch and old
continuation after an intent. Independent physical inspection and a separately
reviewed recovery design are required for an uncertain outcome.

## Resume commissioning without rewriting historical evidence

The relay is bound to the full process generation. After replacement,
independently re-observe the **new** topology and exact stock-only policy;
restore the reviewed stock-only relay for this new generation. The original
relay receipt cannot authorize the successor. The new continuation plan
retains the exact historical `Original` pool enrollment, same settings
journal, same paused-writer binding, and adds the returned
`GatewaySuccessorSHA256`. Set the current `Relay.Config.Boundary` to the
candidate specification, with a newly measured relay binding. No gateway
configuration is published yet. Inspect with `inspect-enrolled-controller`;
obtain fresh independent route evidence and a new native active-paused
prospective proof combined with direct operator status, sign with
`signroutes enrolled`, and run `resume-enrolled-controller`. For the fresh
route evidence, use the **actual successor** enrollment observation's
`generation` and `initial_review_sha256` fields; the old
`inspect-current-controller-url-generation` command uses historical boundary
semantics and is not the input for the gateway-only replacement. For example:

    jq '{generation,initial_review_sha256}' successor-enrolled-observation.json > successor-route-input.json

Use those exact values when independently measuring the original three route
URLs and leaves; the offline enrolled signer extracts the same objects from
the complete successor enrollment observation, and validates the historical
review and fresh route evidence. It does not invent generation data.
The active-paused writer proof must retain the same pause-operation sequence,
activation and file identities, and its audit sequence cannot regress below the
earlier signed successor review. Every later signed continuation repeats the
actual status and prospective read-only proof; the enable review must also
not regress below the committed signed recovery review.
This only writes a recovery receipt; it does not enable pools.

Existing stock-egress policy transition and signed installed-route procedure
remain required. If the reviewed gateway exclusively uses active writer
mTLS plus managed loopback stock demand, an explicit `WriterOnlyRoutes: true`
is available for the later **enable review**. It requires the signed
successor commitment, exact paused writer identity, fresh original pair and
current relay proof, no owner endpoints, one writer endpoint and pinned
ingress peer. The actual mounted active gateway configuration must be
restricted to the two original statically pinned lanes, no local writable
store or stock fallback, no direct owner clients, no additional fleet lanes,
managed stock demand at loopback 9445, and the pinned writer relay. TLS files
must reside in the read-only controller config mount; the actual gateway
server and stock role leaves must match the original sealed pins, and the
writer client leaves must match the reviewed active writer binding. The
existing full-route mode is unchanged and still requires both owner endpoints.

A distinct final review is necessary before the enable command: verify the
new exact egress/listener generation, actual gateway config and installed
relay/ingress, fresh independent paused writer status and current route
evidence; keep both pools disabled until the owner approves that separate
operation. No pool enablement, admission resume, job dispatch or production
deployment follows merely from successor completion. Live scaling and
retirement qualification remain separate acceptance stages.

## Alternative: native, durable writer operation exclusion

The original independently exclusive credential custody procedure above
remains unchanged. A separate lock-only review may be used on the same
isolated two-repository, zero-work pilot if exclusive operator-key custody
cannot be established. This is operation exclusion at the authenticated
original writer/SQLite authority boundary; it is not hostile root or physical
administrator isolation, and is not proof that a shared Komodo account is
independently controlled. The technical reviewer still directly observes the
actual writer, original WAL, E topology, original media/boot and exact
candidate artifact. It must not merely sign an operator-supplied narrative.

Before using this alternative, independently review and explicitly authorize
the measured new native writer and supervisor binaries, same original
writer storage/identity/authority/generation and the writer's private
configuration. Independently verify there is no outstanding previously
authorized enrolled-route/enable effect review and that no unrelated E
transition is permitted concurrently. E cannot infer a newly acquired
writer lock from a previously signed no-lock observation before successor
intent; do not execute any such earlier review. The writer's actual native
exclusion is still enforced independently of the E operator. Set `gateway_successor_review_public_key` to precisely the
hexadecimal raw Ed25519 public key from the original retained route reviewer
SPKI; the supervisor independently enforces the historical SPKI digest.
No private reviewer key or operator credential is transferred to E. No
writer route is added during the stock-only successor window. An old writer
must not be concurrently reachable or used after the durable new exclusion
catalog is created. The native lock state is durable on the original ledger
and old authority-catalog readers fail closed, not silently downgrade.

1. With the original active writer's grants durably paused, both stock pools
   disabled and zero work, obtain the exact native gateway successor typed
   plan digest from `inspect-gateway-successor`. Keep the plan immutable.
   Prepare an authenticated original operator request containing
   `OperationID`, `PlanSHA256`, `LineageID`, `AuthorityID`,
   `ControllerID` (the original stock controller UUID), `QualificationID`,
   `ActivationSHA256`, `PauseOperationSHA256`, `ReviewKeySHA256` (original
   DER SPKI SHA256), `Generation`, `PauseOperationSequence` and
   `HeldUntil`. Use a unique digest for the operation ID; window is at most
   thirty minutes and must cover the fifteen-minute successor review.
   Acquire via the new native authenticated operator command:

       capacity-tier1-writer acquire-gateway-successor-exclusion -config <original-operator-config> -request <private-request.json>

   Acquire is a distinct, separately owner-authorized operation. The writer
   validates original active paused prospective state inside the same
   transaction as the durable lock acquisition. No normal writer operation
   or reconciliation mutation can cross the held lock. Time expiry never
   reopens the writer.
2. Independently obtain fresh direct authenticated `status --pilot-observation`
   and the original read-only WAL prospective exporter as above. Both expose
   exact active lock and append-only history; the exporter verifies the
   acquisition marker and previous safe abort/release history.
   After actual independent technical review, sign with:

       signroutes gateway-successor-exclusion <original-private-reviewer-key> <observation.json>

   Use the same `writer.json` and transfer the same three signed-review
   input/output files to E. This review embeds the native lock, not a
   credential-custody assertion; its legacy custody field is explicitly
   empty. Supervisor validation binds the exact plan, original pause,
   authority/generation/lineage and reviewer SPKI; it checks the same
   signed fresh lock at intent, before and after each Docker effect and
   final readback. Because the writer has no pre-terminal release path and E
   has no writer route, this is verification of the immutable exclusion
   proof for the entire signed window, not a live remote status poll.
3. Only with separate owner authorization run the native replacement. If
   either effect is unknown or any journal is incomplete, the writer remains
   held even after expiry. Never issue a release based on a timeout.
4. If no intent or pending/ack/completion exists, and the review or relay
   expired, the owner can authorize a **native abort** of the exact plan.
   Obtain new direct authenticated lock status and physically read-only
   original WAL proof. Independently observe that the original and candidate
   have not been altered or started through another path. No live stock
   route or previously issued effect review is necessary. Use the exact
   typed plan, not the original observations, and sign:

       signroutes gateway-successor-abort <original-private-reviewer-key> <same-plan.json>

   Transfer the three plan-scoped `native-gateway-successor-abort-<plan-sha>-{review.json,review.sig,writer.json}`
   files privately to the original supervisor admin directory. Then:

       capacity-managed-garm abort-gateway-successor <same-plan.json>

   This holds the same exclusive provider-transition lock as the effect
   evaluator; it refuses every intent or ambiguous journal, verifies
   retained enrollment/history and actual Docker definitions if daemon
   available, and exclusively creates a permanent plan-bound abort fence.
   The fence rejects even a still-valid stale effect review. Never remove
   or overwrite it. No Docker effect, route change or service start occurs.
5. After **either** immutable native completion or irrevocable abort, wait
   until the exact lock's HeldUntil (never earlier). Independently retrieve
   the fresh native terminal export directly from E, verify its retained
   signed authorization, actual terminal journal and actual host state:

       capacity-managed-garm inspect-gateway-successor-terminal <same-plan.json> > terminal.json
       signroutes gateway-successor-release <original-private-reviewer-key> terminal.json

   Use the emitted `gateway-successor-release.json` and detached
   `gateway-successor-release.sig` (64 raw signature bytes). The exact
   operator request is a JSON object with `Release` containing the emitted
   release object and `Signature` containing the lowercase hex encoding of
   the detached signature. Submit only with separate explicit owner
   authorization:

       capacity-tier1-writer release-gateway-successor-exclusion -config <original-operator-config> -request <private-release-request.json>

   The writer verifies original reviewer signature, exact current lock,
   original authority/generation and terminal evidence/receipt digests,
   elapsed window and one-shot release. An expired lock is **not** an
   authorization to reopen. Any unknown outcome remains held.
   Verify actual authenticated status and original WAL append-only history
   after release. Grants remain paused. After abort, a distinct new plan
   may be independently reviewed and a new lock epoch acquired, retaining
   all prior abort/release records. After successful completion, no further
   successor lock is permitted for the original gateway effect. The enrolled
   route review must include the exact independently signed completed release
   whose receipt digest matches the committed gateway successor; it may
   proceed only then, using fresh status/route evidence as above.
   Pool enablement, grant resume, workload dispatch and production remain
   separately authorized.

### Observation-only recovery of an already-started successor

The one-shot stop/start effect is never retried. An actual pinned Docker 26.1.5
candidate's no-memory-limit `OomKillDisable` can be null again after start,
even if false was recorded on create. Only the exact signed dormant hash
may be reconstructed: the retained original and running candidate must both
have explicit numeric `Memory: 0` and literal `OomKillDisable: null`; the
projection to false must match the entire signed definition. All other fields
and exact container lifecycles remain strict. This is not a general null/false
normalizer or permission to edit daemon state.

If the original intent, stop pending/ack and start pending are intact but
the running candidate could not receive its start acknowledgement, keep the
original writer exclusion held. Never manually add an acknowledgement, repeat
a Docker command, renew the original effect authorization, or change the
original signed files. Never attempt recovery if retained stock and ingress
have restarted or changed. The original relay configuration may also have expired: the recovery measures its unchanged stock-only bridge, namespace and firewall using the historical signed review time for configuration validation only. No expiry is rewritten and no relay or role-route authority is granted. All live relay and effect operations still require a currently valid configuration. An expired-but-unreleased writer exclusion is
still held; the original signed effect review is checked at its historical
issuance time exclusively for this readback.

1. On the original E supervisor, run
   `capacity-managed-garm inspect-gateway-successor-recovery ORIGINAL_PLAN_JSON`
   using the exact originally signed plan (including original candidate and
   executable digest). No stock or Docker mutation is performed. The report
   validates the exact pending journal, historical signed review, actual
   old exit and candidate start timestamps within the original authorized
   window, retained stock/ingress process and namespace identities, stock
   configuration/DB/URL identity, candidate executable and committed
   definitions, journal custody, unchanged stock-only firewall, and empty
   disabled pools/history. It does not reuse the revoked old relay.
2. Independently obtain a fresh authenticated writer observation and original
   WAL proof of the **same unreleased lock** and exact audit head. On the
   offline reviewer workstation independently review the actual evidence,
   then invoke `signroutes gateway-successor-recovery KEY REPORT_JSON` with
   that fresh native proof in private `writer.json`. This produces distinct
   `native-gateway-successor-recovery-{review.json,review.sig,writer.json}`.
   Preserve every original review and journal file byte-for-byte.
3. With explicit owner authorization, install these three new private
   files in the original E admin secret directory. Run
   `capacity-managed-garm recover-gateway-successor ORIGINAL_PLAN_JSON`.
   The supervisor remeasures the exact same held physical state twice under
   its exclusive provider/journal locks and checks the fresh recovery review.
   It creates only `native-gateway-successor-recovery-complete.json`, a
   distinct terminal observation receipt; no `1-ack.json` is fabricated.
   An existing original completion or start ack conflicts and is refused.
4. Independently inspect the native terminal receipt with the existing
   `inspect-gateway-successor-terminal` command and original plan. The
   offline `gateway-successor-release` signer validates the distinct
   recovery receipt, original and fresh signatures, exact lock and
   historical timeline; only after HeldUntil may the original operator
   perform the existing signed writer release (outcome completed).
   The original grant pause remains in force. No pool activation or
   job dispatch is implied. Remaining continuation must bind the new
   receipt hash and the new independently qualified relay generation.

If a required observation, signed proof or pending marker differs, HOLD.
This procedure is not recovery from a lost peer, unknown start, or changed
host; those cases need separate independent qualification.

### Same-boot restart after a terminal, released successor (pre-enable only)

A supervised disposable daemon can reach its time limit after the replacement
completed and the writer exclusion was released, but before enrolled route
continuation. Do not repeat the original replacement, recovery, or release.
The old gateway is permanently excluded. The historical successor receipt is
not a credential for a new process generation.

This path permits **only** a restart of all three retained containers on the
same host boot, with the same isolated Docker daemon data root, stock database,
internal network, original settings journal, and completed successor
identity/image. It is not a host-reboot, unknown-effect, partial restart,
migration, or post-pool-enable protocol. Leave both pools disabled and all
writer grants durably paused. Exclude concurrent administration and dispatch.
Require an original native successor review with an exclusive writer lock and
the exact independently signed completed release on that original writer.
A legacy custody assertion alone, a released abort, a pending replacement,
a disputed effect, or a lost receipt cannot use this path.

1. Independently review the retained immutable normal or observation-only
   successor terminal receipt, original signed review, and original writer's
   actual authenticated status and WAL proof. For observation-only
   recovery, retain the historical pending journal and lack of fabricated
   start acknowledgement. Confirm the exact same original writer
   authority, database/identity, pause and zero-work history, with its
   signed completed exclusion release bound to the original
   `GatewaySuccessorSHA256`. Confirm retained Docker data-root inode/device independently against
   the pre-replacement physical record as an operator custody check; the
   native supervisor pins the authentic socket, container/network IDs,
   retained stock DB/config and journal identities, not the root directory
   inode itself. Confirm there is no pool-enable attempt or
   controlled-restart journal, no unknown stock operation, and no
   active workload. If the daemon is stopped, distinguish stale on-disk
   Docker status from actual live processes. Retain the exact four
   container IDs, image/definition hashes and original data root; never
   reconstruct deleted containers or storage. Record the exact historical
   receipt's `Generation.PassthroughGeneration` as
   `GatewaySuccessorRestartFromSHA256`.
2. With explicit owner approval and an independently reviewed preserved
   boundary, restore the same existing private daemon only, with its
   original network isolation, storage, socket and bounded supervisor.
   All containers must be stopped before the native
   `capacity-stock-egress preflight-network`. Use only the candidate
   boundary from the immutable terminal receipt, never the original
   gateway ID. Start the original stock, **retained successor**, and
   original ingress in that order. The old gateway must remain exited.
   Preserve original sealed stock files and database, journal, admin
   records, candidate config/image and unpublished gateway state.
   Follow the stock-only restart/firewall procedure in
   [managed pilot pools](../../docs/managed-pilot-pools.md), using the
   candidate boundary in all new relay/boot plans, an independently
   measured entirely new namespace/three process starts, bounded fresh
   expiry and strictly stock-only egress. Restore only the previously
   approved private and HMAC-only webhook routes for fresh observations.
   No writer/owner ingress role route is commissioned at this step.
3. Create a **new** enrolled plan from the immutable original enrolled
   plan embedded in the terminal receipt, preserving its original
   enrollment, journal, lineage and paused-writer binding. Set
   `GatewaySuccessorSHA256` to the unchanged terminal successor receipt
   digest and `GatewaySuccessorRestartFromSHA256` to the exact historical
   receipt's `Generation.PassthroughGeneration`. Replace only the relay
   binding with the new observed stock-only relay for the retained
   candidate boundary. Set `Enable=false`, no transition or writer-only
   routes. Run `capacity-managed-garm inspect-enrolled-controller PLAN`.
   Refuse any unexpected result. The inspector re-authenticates stock,
   remeasures original sealed files, original DB identity and exact
   disabled pair, requires all three process starts strictly later
   on the same boot and a different shared namespace, verifies the
   original stopped gateway lifecycle and the exact successor executable,
   image and definitions, and emits the new generation plus
   `GatewaySuccessorRestartFromSHA256`,
   `RestartFirstStartedAt` and `RestartLastStartedAt`.
4. Independently review this actual observation against the original
   terminal receipt. Obtain fresh direct writer status and original WAL
   proof observed after the most recent of the three new process starts:
   the historical completed lock release must precede the first new start
   and the original paused writer audit history must extend intact.
   Collect new metadata/callback/webhook role evidence from this exact
   generation after the last process start. Sign with the existing
   `signroutes enrolled` protocol and original offline review key in a
   fresh private directory. Its signature binds the explicit restart
   metadata, plan, fresh route measurements and writer proof; the
   supervisor independently validates the historical signed lock release
   and full retained evidence. Do not sign an observation with arbitrary
   process generation, altered scope, unverified storage, pending work,
   or stale writer/route evidence.
5. Install only the new plan-scoped signed files, and run the existing
   `capacity-managed-garm resume-enrolled-controller PLAN` once within
   the reviewed window. This appends an intent and completion at
   `native-continuation-<NEW-PASSTHROUGH-GENERATION>-*.json`; they are a
   separate signed restart-continuation witness, not a replacement for
   the original gateway successor receipt, effect acknowledgments or
   lock release. No Docker or stock mutation occurs in this native
   continuation; interrupted intent may finish only with the identical
   observation and current valid review, terminal replay is denied.
6. For subsequent reviewed role transition and separate pool enable
   authorization, keep the same explicit restart-from pin in the new
   enable plan. The original stock-only continuation must bind the exact
   same new process generation and start interval. The full original
   gate checks, independently validated route transition and fresh
   writer/route evidence still apply. No grant resume or workload
   dispatch is authorized by this restart. If the bounded daemon must
   restart again before any enable effect, the next continuation still pins
   the unchanged terminal receipt, but must be fully newer than all prior
   same-successor completed generations. Prior signed reviews and their
   writer audit prefixes remain verifiable; a pending different generation
   is held, not silently skipped or replayed.

If any precondition fails, stop and preserve all receipts. Do not reissue prior
effect commands, delete historical intent/receipt files, edit Docker state, or
substitute a different container. This explicitly does not make host reboot,
post-enable recovery, or production operation qualified.

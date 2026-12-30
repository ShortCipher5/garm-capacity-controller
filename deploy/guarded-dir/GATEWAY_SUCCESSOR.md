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

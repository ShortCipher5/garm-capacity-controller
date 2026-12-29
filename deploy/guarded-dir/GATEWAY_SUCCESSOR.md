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
Do not open the active v33 ledger with a dormant inspector. The exporter must
identify both sealed DIR pool/repository/host scopes, the single group, writer
authority, lineage, qualification, generation and audit sequence, and show all
unresolved/charge/grant counts zero. The separate reviewer must verify the
three actual writer TLS role leaf pins against the retained activation
specification (gateway client, allocator client, writer server), not infer
them from a rendered gateway config. Keep the writer paused throughout the
sequence; no concurrent operator resume, handover or activation is authorized.

Prepare an independently reviewed successor image, pin its Docker image ID and
SHA256 of the actual gateway executable. On the same daemon, precreate a
**never-started** candidate with exactly the original gateway's command, user,
mounts, environment, namespaces and complete Docker Config/HostConfig
(except the image selector), no auto-remove and no restart policy. Preserve the
original gateway container record. The supervisor does not pull images,
create containers or copy files. No proxy, credential, owner role or private
key is added through the successor command. The reviewer must establish the
image build provenance and actual immutable ID before signing.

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
  `AuditSequence`, `GatewayClientLeafSHA256`,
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
artifact. Then run:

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
identities throughout. The original gateway remains stopped; the candidate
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
obtain fresh independent route evidence and active-paused writer status,
sign with `signroutes enrolled`, and run `resume-enrolled-controller`.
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

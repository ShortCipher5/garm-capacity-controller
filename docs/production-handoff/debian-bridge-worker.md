# Tier 2 Debian bridge evidence boundary

This path reads and verifies bridge prerequisite evidence; neither verifier
installs packages. It requires a separately qualified, opt-in deployment.
An operator must not substitute a synthetic trust key, a newly computed
manifest pin, a generic shell command or a local APT cache for any input.

1. **Offline source authority.** Verify the complete cooled Debian lock and
   independently held suite/keyring and crypto policy using
   `verify_bridge_dependency_with_static_sqv`. Provide only an independently
   reviewed static helper and its exact source-manifest digest. No helper,
   keyring or runtime is discovered from the target. The stage pins the exact
   inner SQV executable, loader and every loaded DSO to the locked archive;
   the child uses isolated namespaces, sealed descriptors and a bounded reaper.
   Record the verified evidence document's own SHA-256 separately from the
   bytes sent to the controller. Clock/validity or any missing signer refuses.
2. **Target-side witness.** An authenticated controller obtains a challenge
   from the exact pinned SSH inspection. The challenge is not authority.
   The independent root witness validates the configured target ID, local
   Debian 13 amd64, machine ID and Ed25519 SSH host key; verifies the protected
   artifact manifest, commit, static image, UID and isolation profile pins;
   and reads from a single pinned `/var/lib/dpkg` hierarchy with no file/path
   fallback. It stages the request and approved worker as sealed files,
   opens no package network source, and passes only the fixed descriptor
   roles to the child. The child obtains all read-exclusion locks or refuses,
   observes the exact status and clean pending state, then exits. The root
   parent owns the direct pidfd, output and reaper. It signs a result only
   after successful exit, exact source recheck, and fresh lease. Its signing
   key is never passed to the child or controller. Unconfirmed cleanup
   permanently withdraws this process, with no retry; the external service
   owner must stop and reap the scope before accepting a fresh review.
3. **Review vs apply.** Independently configure the exact witness Ed25519
   public key and artifact/source/isolation pins on the controller. Its
   review verifier must validate the canonical short-lived witness against
   the initial authenticated target and independently pinned Debian evidence,
   restage the owner-only local archive and match exact sealed bytes. An
   archive preview is not a prerequisite plan. Only verified absence can
   produce the single-package install review; already-installed matching
   state is diagnostic, and mismatched versions or partial states refuse.
   This review is not dispatch authority. Package locks were released:
   an independently authorized one-shot apply owner must revalidate state,
   archive custody, and exact scope under the actual apply exclusion
   before any physical package-manager write. No replay or recovery by
   retrying an uncertain outcome.

The static worker target is `./cmd/capacity-dpkg-diagnostic` and has no
general CLI. A commissioning build requires linux/amd64, CGO disabled, exact
reviewed commit and independent artifact/source enrollment, a protected
dedicated service UID, executable and non-executable memfd policy, protected
procfs, capability to create the required child namespaces, and explicit
outer process containment. Existing source tests compile and run the actual
worker only against a disposable package database. They do not qualify a
real installed target, namespace policy, signing key, or bridge application.

## Separately approved apply artifact

`DispatchBridgePrerequisiteInstall` is the opt-in target-side entry point
for the **one** qualified bridge package. Maintain the existing stock setup
route separately. The controller authenticates the operator, journals and
signs `BridgePrerequisiteApplyStatement.SigningBytes()` before dispatch, and
never retries an uncertain intent. The target consumes the same exact
attempt into a private, device/inode-pinned journal, durably before launch.
Keep that journal independently retained when restoring the controller.

Commission an independently reviewed static amd64 installer image and
its canonical, LF-terminated manifest (`bridge-prerequisite-installer` role,
`capacity-bridge-install` name, `garm-bridge-prerequisite-install/worker-v1`
protocol, version 1 and mode 0555). Pin the manifest, source commit, image,
the code-defined installation isolation digest, exact root target and
machine ID, valid-until, and the controller approval public key. The
qualified static worker owns the exact one-package physical action and
its independently reviewed subordinate runtime, package manager
configuration, filesystem/loader/helper/maintainer-script closure, trigger
policy, and DB-lock semantics. It must never resolve ambient PATH, accept
an arbitrary path/command, reach a package network or restart Incus.
No stock dpkg command or uncommissioned installer image is a fallback.

The exact child receives argv `<name> <protocol> <attempt-sha> <plan-sha>
<status-before-sha> <archive-sha> <native-version>`; inherited FD 3 is
the sealed static executable and FD 4 the sealed archive. It must make
mount propagation private, mount fresh proc for its new PID namespace,
then send byte 1 on FD 6 and close it. It may read the archive and act
only after receiving byte 1 on FD 5. Missing readiness, EOF, or failure
to verify private namespaces and the live pinned target withholds release.
The parent retains the frontend lock; the installer must independently
recheck the given pre-state under its exact dpkg internal lock and refuse
anything other than the approved native package absent. The worker runs
in a kernel-created PID namespace: the parent checks the original PID1
and fresh proc mount, waits for exact exit, then confirms the exact
installed version and no pending package or trigger state while still
holding frontend exclusion.

- `refused_before_spawn`: no process was created in this invocation.
  A spent attempt is still never reusable.
- `possible_effect_hold`: prior spend, post-launch uncertainty, timeout,
  incomplete package state, bad postcondition, or durable closure failure.
  Keep the original intent and do not retry automatically. A stuck owner
  needs outer reaping/reconciliation; no success inference from package presence.
- `verified_finite_closure`: original exact child reaped, scoped postcondition
  verified, and canonical original receipt durably retained at the target.

A lost reply may be reconciled via authenticated
`ReadBridgePrerequisiteInstallResult` for the exact original signed intent,
including after the approval expires. This never dispatches. Missing or
tampered records are held. The integration remains default-off. The
provided fixtures use a synthetic sealed installer that only updates
temporary package-state bytes; the commissioned production installer
artifact, outer owner, and real isolated install are separate deployment
and qualification gates, not evidence supplied by the fixtures.

## Commissioned target transport (default off)

Build `cmd/capacity-bridge-target-owner` separately. It listens only when invoked
with `--enable-commissioned-target-owner` and an independently commissioned
`/etc/garm/bridge-target-owner.json`. Neither the gateway nor existing
onboarding runs or installs the target owner. Use a dedicated target root
service and an externally owned lifetime boundary; bind a specific management
IP and numeric port, never a wildcard or public ingress. The target retains an
exclusive flock on its exact protected journal directory throughout service.

The root-owned JSON file uses the exported `BridgeTargetOwnerConfig` field
names. Set `Listen`, the gateway client leaf's SHA-256 DER digest
(`ClientCertificateSHA256`), the target TLS certificate and key file, and both
existing `WitnessPolicy` and `ApplyPolicy` profiles (with matching target and
machine pins). Provide `WitnessKeyFile` as the raw 64-byte Ed25519 private key;
do not set `WitnessPolicy.Signer` in configuration. Set independently pinned
`InputSHA256` and `InputFile`, the reviewed `ArchiveFile`, and separate exact
`WitnessManifestFile`, `WitnessArtifactFile`, `InstallerManifestFile` and
`InstallerArtifactFile`. Private keys need root-only permissions. The gateway
independently enrolls the owner endpoint, the exact target server leaf's SHA-256
DER digest, and its own dedicated client identity. Both leaf certificates are
Ed25519, non-CA, time-bounded, explicitly permit digital signatures and have
the appropriate ClientAuth/ServerAuth EKU; exchange only the single leaf
certificate, not a chain. Do not reuse SSH keys or approval/witness keys as TLS
credentials. TLS 1.3 is mutually authenticated to exact leaf pins, with no CA,
TOFU, certificate replacement or plaintext fallback. Commission and rotate
the pins out of band; do not send secrets as request data.

The gateway calls `incussetup.ExchangeBridgeTarget` with the independently
configured endpoint, its connection identity and exact target leaf pin. The
only admitted operations on `BridgeTargetProtocol` are:

- `produce` accepts only the exact challenge from an authenticated live preview.
  The reply carries the signed, bounded witness, not raw package state.
- `dispatch` accepts that same challenge, its signed witness, and the exact
  independently signed original approval, already reserved in the gateway's
  durable journal. The owner reconstitutes opaque evidence from pinned local
  source bytes and sealed archive checks. The canonical review plan uses the
  witness's signed reaping instant, not verifier-local receipt time; both
  verifiers separately check their local lease. Reconstitution is not a new
  approval. Even without a client connection the owner finishes only within
  its bounded scope. All errors and nonverified dispatch outcomes stay held.
- `receipt` accepts only the original signed approval for authenticated
  read-only lookup; it cannot repeat the attempt, and can identify expired
  approvals. Only an exact finite journal closure clears a hold.

One canonical size-capped frame per fresh TLS connection, bounded read/write
and work deadlines, no configured operations or paths from the wire, no child
keys, no automatic redispatch. Per-attempt target records persist across
restarts. This source does not supply a commissioned production installer,
enroll certificates, enable the route on hosts or qualify the live package
transaction. Collect the current witness after obtaining operator intent; do
not stretch the short witness freshness window to accommodate an idle review
screen, silently refresh approval, or reuse a changed plan.

The Add Server setup bearer role can review a package change, confirm its
exact expiring digest, or look up the retained receipt. Ordinary dashboard
credentials are insufficient. The allowlisted setup target must explicitly
name its protected `bridge_apply_configuration_file`; omit that field for
read-only archive previews. The setup configuration supplies no executable
through HTTP. The gateway waits to dispatch until it commits the exact
confirmed approval in its journal. It does not restart dispatch if an HTTP
response is lost or the gateway restarts. A refusal without the target's
durable finite receipt remains held. Only receipt lookup may settle it.

The separate stock Incus operation requires a new authenticated inspection
and explicit confirmation after package closure. The gateway serializes
legacy setup mutations against unresolved package intents. Preserve both
journals across restart and backup; if either journal or its original
commissioned identity is unavailable, keep package apply disabled and
reconcile with the original owner out of band. Do not use restored controller
state as evidence that a host was unchanged.

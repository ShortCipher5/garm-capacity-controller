# Disposable CREATE service-pair acceptance

From a Linux checkout with CGO: `go test -tags guardedqualification -race
./internal/nativecontrol -run '^TestGuardedDisposablePair$' -count=1`.
To ship the same fixture separately, export the Docker target
`guarded-pair-acceptance` and run `./guarded-pair.test
-test.run '^TestGuardedDisposablePair$' -test.v` on a compatible disposable
Linux host. This is a compiled test artifact, not a service or a live trial.
It creates temporary keys, SQLite state and loopback listeners. No services are
installed. Ordinary builds and routes are unchanged.

The lab claims constructor resolves the existing domain binding from
an unbound disposable SQLite ledger, verifies the exact controller TLS leaf,
requires the enrolled owner's client leaf on every request, and exposes only
consume-parent, claim-CREATE and final generation grant. The fixture enrolls
through a fresh pinned observation, obtains an actual stock placement grant,
and exercises all three over loopback mTLS using the real client. First burn
succeeds, replay fails; ordinary listener has no final-grant route. No Incus
mutation occurs.

The isolated owner constructor requires an actual protected private native
client, live boundary and capsule enforcement readback, and original daemon
identity. It opens, never initializes, the original journal by exact lineage
and derived scope; a used/stopped state cannot register. The guarded execution
server owns the sole client slot and only accepts the existing guarded routes.
No code in a production entrypoint calls either constructor.

**Not yet installed:** this branch's conventional bounded-client check requires
a Domain and old-style boundary, whereas the sealed capsule client contains
a Running capsule instead. As a result the owner cannot complete a positive
capsule startup with this build. Do not wire a bare CheckScope return in as a
blanket replacement or weaken the default gate. A positive qualification needs
scoped capsule readbacks (birth, original process and socket, cgroup limits,
storage, device and egress), live exclusivity and independent restore custody,
then exact original native operation evidence under loss/restart. No rollout,
successor, release, or production grant is authorized.

## Inspection before enrollment

The optional lab build now has a separate GET-only
`nativecontrol.NewDisposableCapsuleDiscovery` constructor. The caller holds the
actual sealed `nativeapi.Client`, three independently verified discovery TLS roles, and
trusted capsule pins. Each startup and successful authenticated GET requires
two real capsule enforcement snapshots and sealed storage category readbacks,
surrounding a read of the private native socket against its original identity.
Pins cover domain, policy, native key/origin/scope, image, device program,
egress, limit digest and budget digest (SHA256 of Go JSON of the full
nativezfs.CategoryBudgets object). Native binary and launcher are also
compared with the pinned partition policy. Names or signatures alone do not
pass. Check the authoritative installation inventory, not values from the
service being inspected, for the expected pins.

This separates capsule identity inspection from the legacy mutation gate
without opening the generic gate. A verified GET may support the existing
controller enrollment flow but cannot submit a CREATE, START, DELETE or
release. In the owner execution constructor this check now runs first, followed
by the unchanged mutation refusal. The compiled fixture can verify the decision
logic and revocation; it cannot manufacture a real Running capsule.

## Exact built artifacts (opt-in, no privileged host required)

`check-guarded-owner-artifacts.sh` checks four separately built Linux
artifacts: the ordinary owner binary (`go build ./cmd/capacity-native-domain`),
the same target built with `-tags guardedqualification`, and the compiled test
binaries (`go test -c -tags guardedqualification`) from `./internal/nativecontrol`
and `./internal/nativeapi`. Use distinct `-o` paths. Pass each path in that order,
followed by its SHA256 independently recorded from the reviewed artifact build.
Run the script as an ordinary user with trusted binaries only; it executes them.
The verifier checks private copies and uses no deployed service, credential, VM
or remote fixture. A zero exit means the two actual owner programs refused
activation and the two named disposable tests passed; the tagged build is **not**
an override. This is not an installed writer pass.

The VM-local quota probe (#472) is an independent prerequisite diagnostic. Its
success marker verifies a stopped dummy, not the installed capsule, and is not
an input to this launcher. A positive installed run needs an approved dedicated
host/VM with working VM-local ZFS, cgroup v2 delegation/systemd, BPF device
confinement, private namespaces and egress, a pinned offline-built capsule
image, and role TLS pins. Bound the real owner and controller to independently
controlled durable state and restore authority; verify exclusive mutator
visibility on the actual private socket, including alternate roles and admin
paths, on that topology. Keep the installed build, fixture, image and observed
state identities together. The marker cannot stand in for those checks or
register a mutation listener.

# Protected Worker phase observation (review only)

The guarded `garm_protected_worker_phase_review` Linux prototype has no
caller in any command, service, runtime image, provisioning path or gateway
configuration. It does not install a runner or publish job metrics. Its
native side can exercise one held-allocation CPU/RAM sample between two
positive checks of the very same Worker execution phase; the tests can run it
against a deliberately synthetic Worker protocol peer. Counts are cumulative
allocation CPU and instant allocation RAM, not a complete GitHub job total,
peak, or a sizing/enforcement input.

## One reviewed upstream version

The source plan is anchored to Actions Runner v2.338.2
(`d1eb12d4b115c301201de27d667284e1a80f2ab5`), not a claim that the released
artifact has a protected Worker endpoint. A supported upstream facility
could implement this contract. Stock shell and container hooks do not.
A maintained build would need:

- A protected capture owner launched independently of job-controlled inputs
  and a modified, pinned Worker under its own non-root kernel principal.
  The exact owner starts the Worker with an original pidfd from launch;
  no PID/name scan substitutes for this. The protected Worker dials only the
  owner's private Unix stream socket, using kernel peer credentials to check
  the owner before reading any requests. The prototype only implements the
  capturing owner's accepted-socket half. The native check refuses a
  configured job UID equal to the capture owner's effective UID or Worker
  UID, and refuses a Worker UID equal to the capture owner's effective UID.
  Distinct UIDs alone do not prove isolation: independent credential custody
  and the socket ancestor ACLs must also prevent job access. The owner
  independently isolates **all** execution paths from the Worker principal
  and socket (host script, Node, CLI/plugin subprocess, containers, pre/post
  and cancellation). Job children never inherit the socket or any control
  credential. Do not deploy the stock Worker under a new UID and then execute
  job code under that same UID.
- In the pinned Worker, create one irreversible execution epoch inside
  `JobRunner.RunAsync`. Bind a native-owned immutable dispatch pin to the
  GUID from the authenticated Listener-to-Worker request, the one-use worker
  epoch, and independently proven numeric GitHub job/repo/workflow/run/
  attempt/runner registration. The GUID and GitHub REST numeric job ID are
  different objects; a verified bridge is required. Worker receives only
  the protected exact approved tuple from the native launcher, never from
  workflow input or the sampling request. Authenticate pin before work.
  Admit the measurable phase immediately before trusted step execution,
  within the branch entering `StepsRunner.RunAsync` in
  [JobRunner.cs](https://github.com/actions/runner/blob/d1eb12d4b115c301201de27d667284e1a80f2ab5/src/Runner.Worker/JobRunner.cs#L209-L260).
  Later phase changes must use a single nonreentering state transition:
  `unused -> active -> ended`, with cancellation/error/shutdown as
  irrevocable end. A single phase latch guards the active check and immutable
  reply snapshot after a complete incoming nonce. Release it before bounded
  socket I/O so a stalled caller cannot delay job completion. Finish/cancel
  clears the phase before finalization; independent shutdown closes the
  channel. Return no positive reply before entering or after ending. Verify
  all paths (including initialization failure, asynchronous cancellation and
  untrusted step principal separation) under the installed runner build.
- Existing stock protected image launch verifies and executes only its
  pinned `Runner.Listener`; it does not preserve protected Worker launch
  ancestry or carry a qualified launch pin to this owner. The immutable
  image/descriptor requires separate review of maintained Worker bytes,
  current compatible protected layouts, installed execution fence/owner,
  and the approved release profile. Do not swap a stock asset in an
  existing lock or infer eligibility from a successful synthetic proof.

## Private stream contract for that build

On each one-capture connection the owner sends exactly 32 random raw bytes,
then reads one fixed 120-byte reply, twice. The protected Worker under the
same still-active epoch returns exactly:

```text
8 magic bytes: 47 41 52 4d 00 50 48 31     (8 bytes, GARM<NUL>PH1)
32 request nonce bytes exactly echoed
32 immutable Worker epoch bytes
16 dispatch GUID bytes in canonical RFC 4122 order (not default .NET bytes)
32 allocation scope digest bytes
```

The scope digest is
`SHA256("garm-protected-worker-phase/v1" || NUL || exact canonical Go JSON(FreshScope))`;
the protected launcher establishes it, not the request or a workflow step.
A maintained .NET Worker would use
`Guid.TryWriteBytes(destination, bigEndian: true, out written)` with the exact
16-byte field and emit the other bytes as received from its protected launch
pin rather than guessing JSON or cross-language digest serialization.
Terminate the channel on a malformed or inactive read. There is no timestamp,
credential, command, selector, or user data on this socket. The positive
reply type itself means ACTIVE. Use a closed namespace with no untrusted UID
able to pass or access the stream. Nothing in this protocol grants custody.

The native side checks accepted peer PID/UID/GID and same original pidfd
before/after both frames, uses independent fresh nonces, rejects changed
epoch/dispatch/allocation, and holds a strict controller-local deadline.
It checks the existing `jobcounters.Producer` scope and reads the single
cgroup descriptor between the two exchanges. The first reply is received
before the read and the second request is sent after; no worker clock or
GitHub timestamp is estimated. These causal bounds prove an interior
observation only with the same qualified nonreentering active phase.
A post-job event arriving late cannot substitute for the final active check.

**Publisher boundary:** legacy #433 v1 requires a complete independently
attributed GitHub service-clock interval. It cannot represent one local
phase-bracketed sample, and the prototype has no v1 adapter or public result.
Keep GitHub timing/outcome separate. A later explicitly versioned publisher
can expose well-labeled local allocation CPU deltas over bounded elapsed
time and observed RAM samples under separately installed owner, exact
numeric job binding and reviewed evidence lease. Do not copy local bounds
into UTC, claim a service-clock duration, or feed the sample into sizing.

## Local and isolated-fixture checks

`go test -race -tags garm_protected_worker_phase_review ./internal/nativecontrol -run '^TestProtectedWorker'`

The transport/accounting subset uses an in-process stream and explicit synthetic
counter values; it explicitly is not a successful AF_UNIX credential test
or true runner workload. The self-pidfd test performs real read-only Linux
identity checks. A deliberately separate isolated root test invocation can
set `GARM_PROTECTED_WORKER_PHASE_FIXTURE=1` to run probe/negative cases with
real distinct low-privilege test UIDs on a temporary Unix socket. It has no
vendor code, scopes, host setup, user database edits or workflow job; do not
interpret any fixture pass as qualified installation.

# Tier 3: installed pressure observer qualification (not yet qualified)

This acceptance contract covers read-only current host pressure. Qualify per-job
accounting, pressure history, and new-placement holds independently.

## What can run today

On Linux at #882 (`b004c893f6457a7941d61449531c0d1486dccdc0`), the focused disposable regression is:

```sh
go test -count=1 -run '^TestInheritedPressureOwnerWithdrawsSignedLoopbackObserver$' ./cmd/capacity-gateway
```

It uses a real child process, signed synthetic topology and identities, a temporary loopback listener and verified TLS. Closing the parent's only pipe writer stops that child before approval expiry. Its free port, temporary files and injected authority are fixture inputs. The default-off installed command and private supervisor inputs are specified in [Guarded writer site](host-pressure-observation.md#guarded-writer-site).

## Evidence required before admitting an installed child

1. Record exact binary/image digest, configuration snapshot digest, approved numeric loopback address and port, and generation. Verify the installed binary, not an adjacent checkout. A random test port, wildcard bind, DNS fallback, inherited network listener or retry on an arbitrary port does not qualify.
2. The independent owner observes the complete enrolled roster against the actual stock receiver. Record the receiver identity, provider/repository associations, identities reserved for dashboard TLS and SSH, source of each association, and generation. Record omitted, extra, duplicate and mismatched rows as failures. Verify that the collector has only the dedicated managed read credential and that it cannot fetch runner credentials or change stock settings. Keep upstream stock and writer operator credentials in their respective control domains.
3. Prove exactly one deployment writer can publish or change this cohort. Give each immutable cohort a stable monotonically increasing generation, persisted across supervisor restarts. A measurement timestamp, sample counter or reusable PID is not a roster generation. Withdraw before enrollment removal, replacement, identity change, config replacement or binary change. An observer that cannot exclude other writers or detect loss of its authority must remain off.
4. Inspect the actual child mount namespace and effective UID (65532). Anchor under root-controlled, non-replaceable parent directories. The public operator trust file is fixed at `/etc/garm-capacity-controller/observer-pressure-trust.json`, root-owned, mode 0444. In that directory the detached inputs are `observer-pressure-authorization.json`, `observer-pressure-manifest.json` and `observer-pressure-bundle.json`. Service-owned protected inputs must pass the actual EUID-bound 0600 reader **and** be mounted read-only; file mode alone does not prevent the owner from rewriting or replacing them. Reject writable parents, symlink substitutions and writable alternate views. Check the exact config and TLS/SSH files used by the child, not files inspected outside its namespace.
5. Before listener creation or sampling, independently reproduce the typed canonical bundle using the observed topology and actual config digest. Verify envelope authority, validity window, exact detached bytes/digests, identity reservations and live epoch. Missing, stale, malformed, ambiguous or mismatching evidence must produce no dispatch. Do not enable history by accepting an unverified retention claim.

## Withdrawal, replacement and rollback evidence

In a disposable authorized installation, exercise both a healthy read through the pinned loopback listener and negative starts (wrong identity, modified bundle, expired approval, preclosed writer, wrong ownership or listener address). Capture which check refused and whether a listener or sample actually appeared. Do not log private material.

The supervisor owns the **only** writer. Verify that closing it, supervisor death and expiry each stop serving. Wait for and reap the old child and all descendants; verify the old listener is gone and no further dispatch can occur **before** mutating the roster. EOF notification alone is not synchronisation. Replace a host under the same display name: old evidence and generation must be refused; only independently observed new identities and fresh authorization for a higher generation qualify. Retire old samples/history rather than relabeling them. Verify restart never silently resurrects an obsolete epoch.

Rollback means revoke/close, reap, verify no listener or new samples, and return to the unchanged default-off path. Never restore an old generation to make rollback pass. Capture timestamps, version/digests, roster generation, refusal reasons, listener observations and process-exit evidence; redact sensitive values. If packaging, independent receiver evidence or exclusive writer ownership is missing, record **blocked**, not passed. This contract authorizes no live change.


The writer's native domain ledger sequence and the enrolled observer's
connection revision are separate counters. Supply both original bindings.
The current canonical assignment report and the signed monitor review must
identify the same host, daemon key, origin and route. Restart and test
withdrawal with either reviewed identity changed.

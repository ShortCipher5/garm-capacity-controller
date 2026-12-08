# Disposable process-separated checkpoint

Run on a Linux development or CI machine with Go's race detector and SQLite's
CGO build prerequisites:

```sh
sh qualification/custodywitness/check-process-custody.sh
```

This is an isolated source-level check over the exact #502 checkpoint verifier,
the #493 witness file and the #496/#497 history-measurement grammar. The
controller signer and fixture writes compile only into the test binary; no
owner journal, controller runtime writer, native API, or mutation callback is
included. Each signer opens only a closed, checkpointed fixture with SQLite
read-only immutable mode. An absent, aliased or sidecar-bearing file is not a
readable snapshot. Do not use these readers for live or partially copied DBs.
It starts two children of the same test binary with a different enrolled
fixture database each, no inherited service environment, and distinct keys
generated and held inside those processes. Only challenge pins, public keys and
signed observations cross the local test pipes after startup. The parent
retains the witness in a third temporary directory outside both restore roots.
The single-store and joint rollback cases replace SQLite bytes at their
original paths between reads while the signer keys persist; the fixture
independently verifies the signatures to distinguish rollback refusal from an
unreadable database. It also compares the post-check DB bytes and rejects any
new sidecar. The fixtures use genuine controller fixture enrollment and audit
advancement, and an exact schema-2 owner fixture with only acceptance inserted;
no terminal proof, native result, or claim is fabricated. The known current pair
must pass before and after rollback.

The harness takes no database paths, credentials, server addresses, or custom
executables. Its only stores are created by the test. This is **not** a
deployment harness: the processes share a host, UID, executable and filesystem.
The parent performs the disposable restores. A passing run proves neither
independent backup/restore policy and keys, exclusive Incus socket permissions,
nor an authoritative barrier that prevents a restore-and-return between reads.

#488's packaged binary refusal remains a separate check. #489's operator
stop/resume review remains a separate stack: it requires independent installed
authority and does not derive that authority from passing this harness. Do not
attach this result to readiness or enable any writer mode. Stop at offline
qualification until separately administered storage/restore, role key custody,
and native sole-writer enforcement can be proven on the authorized topology.

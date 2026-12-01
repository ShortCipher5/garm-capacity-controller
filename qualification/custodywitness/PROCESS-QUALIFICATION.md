# Disposable process-separated checkpoint

Run on a Linux development or CI machine with Go's race detector and SQLite's
CGO build prerequisites:

```sh
sh qualification/custodywitness/check-process-custody.sh
```

This is an isolated source-level check over the exact #502 checkpoint verifier,
the #496/#497 SQLite exporters combined in #498, and the #493 witness file.
It starts two children of the same test binary with a different enrolled
fixture database each, no inherited service environment, and distinct keys
generated and held inside those processes. Only challenge pins, public keys and
signed observations cross the local test pipes after startup. The parent
retains the witness in a third temporary directory outside both restore roots.
The single-store and joint rollback cases replace SQLite bytes at their
original paths between reads while the signer keys persist; the fixture
independently verifies the signatures to distinguish rollback refusal from an
unreadable database. The known current pair must pass before and after rollback.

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

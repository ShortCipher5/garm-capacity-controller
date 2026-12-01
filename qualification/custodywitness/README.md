# Independent paired history witness

The witness retains the exact pair of controller and owner generations and
canonical history digests. The Linux fixture serializes advances with a real
directory lock and publishes with file sync, atomic rename, and directory
sync. A staging file left by an interrupted publication blocks verification
and advancement. There is no live enrollment, route, authority port or
automatic recovery path.

The directory must reside on a third storage and restore authority, operated
by a principal not controlled by either writer or by their recovery jobs.
The custodian's process must exclusively own the directory. Both writer
backups must be restorable without rolling back the witness. Separate paths,
mount labels, this package's configured authority ID and 0700 mode are **not**
evidence of independently administered recovery. Rollback of the witness
itself is outside this fixture's protection.

- `InitializeFresh` is allowed only for a newly enrolled empty directory, never
  to recover from a missing witness. Pin the custodian identity and paired
  enrollment scope separately from the local stores.
- `CheckExact` consumes verified current exported histories, not operator
  input, path hashes, or stale observations. Each canonical digest must cover
  the store's grant/dispatch history and its independently observed identity.
  Read the actual stores while quiescent or under an authoritative barrier.
- `Advance` is compare-and-set on the exact previous pair and only permits a
  forward generation with a new digest, or an unchanged cursor on one side.
  Establishing a consistent quiescent snapshot and handling an interrupted
  publication require an independent protocol. Do not infer safe retry,
  settlement, or restoration permission from a mismatch or lost reply.

`go test -race -count=1 ./qualification/custodywitness` exercises the durable
fixture across new opens using real file replacement of the two synthetic
history exports. It rejects controller-only, owner-only and joint rollback,
same-generation substitution, missing/broken custody and competing advancement.
It does not couple the witness to current controller/owner append paths: that
needs authenticated history exporters, independent service custody and a
restart/restore qualification on the disposable installed topology. Never
bypass the existing closed mutation fence with a passing fixture.

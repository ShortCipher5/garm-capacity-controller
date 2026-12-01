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

### Real native owner SQLite observation

`incusownerjournal.ObserveHistory` reads one exact scope and lineage from the
owner's private SQLite journal, without opening a writer. It hashes the
committed accepted requests, one-shot dispatch claim, terminal evidence and
stop state. Generation monotonically counts those changes in this schema;
hash ordering is independent of row order. The optional reviewed operation
must match its accepted epoch, request and payload digest. A retained
terminal witness is still not an outcome settlement or release receipt.

The owner rollback exercise now advances a witness with actual SQLite
observations, restores the older SQLite bytes under the same lineage, and
shows that the independently retained witness rejects the old head after
reopen. The other half of this specific test remains a fixed controller
fixture. This is not installed attestation or authorization. Production
still requires authentic current exports and genuinely independent custody.

### Paired signed disposable evidence

Both real SQLite exporters can now measure and sign their own role-bound
head. The paired verifier requires the same fresh challenge and exact common
scope, and independently pinned distinct role keys and lineages. The test
captures prior bytes from both stores, then verifies that fresh signatures
cannot persuade the reopened witness to accept rollback of either store
or both. Both stores and the custodian are same-host test fixtures. Real
key custody, coordinated freshness and independent anti-rollback storage
remain installation requirements. No writer calls this verifier.

`Witness.CheckStableCheckpoint` contacts neither source unless the enrolled
witness already exists and is readable. It requests two fresh, role-pinned
rounds (controller, owner, controller, owner) and requires all four reads to
match the same independently enrolled head. It then verifies that custody did
not advance during collection. Reads are synchronous and must honor the caller's
context. This detects changes visible in either round and rejects cached
responses, but it is not an authoritative writer barrier: an intervening
rollback and return can escape sampling. Never use a passing observation as
write permission or as a replacement for independent storage custody.

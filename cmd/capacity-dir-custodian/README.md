# Private dir storage custodian

This command is absent from existing service units and disabled by default. Its
two subcommands take the same owner-only configuration file.

```
capacity-dir-custodian provision PRIVATE_CONFIG
capacity-dir-custodian serve PRIVATE_CONFIG
```

Provision writes an immutable enrollment into a new, already-created private
0700 ext4 journal directory outside the allocation mount. It does not create,
attach, mount or reformat storage. Keep the journal across process restarts.
Serve binds a literal loopback HTTPS address with separate pinned owner,
reader and storage-anchor TLS roles. The installed command currently serves
retained evidence only. New leases and physical retirement stay held until
the platform exclusion mechanism is wired and commissioned. Use the existing
retirement anchor protocol with its own binding
and dedicated journal/head stores for this allocation. The configured initial
head must come from independent commissioning. Never use the owner write
journal as the storage anchor.

The enrollment contains the original `allocation`, `paths`, a relative root
path beneath the enrolled mount, an `exclusion_policy_sha256` and the
`initial_head` (the anchor's epoch and checkpoint). Keep the native owner's
receipt key, host enforcer key, and storage signing key separate. The key and
TLS fields pin separately supplied material; provision generates no keys.

The owner role's lease and retirement operations require the commissioned
exclusion mechanism in addition to the signed original evidence. The reader
can read or recover publication of an existing positive terminal
record. Recovery never retries physical retirement. A missing original
record, incomplete kernel result, noncurrent anchor or replaced identity
holds the charge. Preserve all records after any unsuccessful response.

The signed exclusion permit is an installed authority contract. Its issuer must
enforce exclusive access to the original loop index, mount and backing inode
for the lifetime of the allocation, including from other privileged actors,
and keep that exclusion while a syscall is in flight. Private directory mode,
a lockfile, a mount namespace and a signed configuration alone cannot enforce
this against host root. Root outside the enforcing boundary is trusted.
Hosts that cannot commission that boundary must leave custody disabled.

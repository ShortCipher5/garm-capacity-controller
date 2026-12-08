# Retirement custodian (explicit serve only)

This Linux entrypoint is intentionally not started by existing services.
Its only operational command is:

    capacity-retirement-custodian serve PRIVATE_CONFIG

Use a root-owned protected config and TLS material. The literal listen address
must be loopback with a nonzero port. The service accepts only the independently
enrolled owner and receipt-reader roles over mTLS. Owner mutation and historical
receipt reads are separate capabilities. Neither role authorizes release based
on accepted operation bytes.

Configure the journal and independent monotonic head stores explicitly. Both
must already be provisioned, on different devices and with independent custody
and backup/restore lifecycles. Review the binding, head authority and lineage,
and both client SPKI pins separately from the store contents. The startup
`pinned_head` is independently reviewed evidence of the current head, not a value
to copy from the journal. A pending advance, mismatched checkpoint, missing
file, unavailable store, or stale startup pin prevents serving. The command
does not initialize, repair, resubmit, or recover any operation.

Provide a pre-provisioned private, local durable receipt directory. There is
no default path and no fallback to temporary storage. The command does not
install a unit, expose a public listener, enable the gateway, or qualify an
installation. Separate installed review must verify real storage and role
boundaries before use.

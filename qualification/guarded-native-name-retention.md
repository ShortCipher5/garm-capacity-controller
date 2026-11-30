# Existing name reservation and owner drain checks

The central `native_executions` schema owns the durable reservation. It stores
the permit, request and exact native name before dispatch, uniquely reserves
`(domain_id, native_name)` and forbids rewriting/deleting the reservation.
The domain enrollment is immutable and binds a unique host and role leaves.
Subsequent consumed owner and CREATE-step claims reference the original row.
The in-memory owner name map is defensive; it is not the durable reservation.
A second name ledger on the same owner filesystem is not a new trust boundary.

The regression tests reopen the actual SQL stores after first-dispatch
uncertainty. They challenge the precise unique index with a distinct permit
and request, exercise the immutable triggers, advance the owner journal's
stop-new boundary on another handle, and show the stopped journal cannot
promote a successor while a dispatch remains unknown.

These checks establish behavior for cooperating processes using the same
retained stores. They do not establish exclusive native socket access, detect
a rollback of both stores with their matching identities, prove daemon
continuity, or release any allocation. Do not start a successor on a copied or
fresh journal merely because these tests pass.

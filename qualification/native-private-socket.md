# Private native Unix socket preflight

The fresh owner records the outer domain and direct Incus directory identities
and revalidates them for each new authenticated socket connection. An outer
directory must remain root-owned and mode 0700; the direct Incus directory and
every ancestor must remain nonsymlink, root-owned and not group/other writable.
Observed drift permanently quarantines the live owner path rather than assuming
that its previous exclusivity can be restored by fixing permissions.

The hosted test uses a freshly minted Unix socket on the disposable GitHub
runner, not a running Incus instance. Without supplementary groups, a subprocess
must get EACCES; relaxing the outer mode must permit the direct Unix connection
(positive control) and fail the owner preflight. No production path is enabled.

This check does not prove that the permissions never changed between checks,
prevent privileged break-glass access, prove Incus immutable per-name
acquisition, or authenticate a generation across rollback. The independent
owner-generation anchor and a real rooted disposable Incus test across both
the owner and daemon boundaries are separate requirements.

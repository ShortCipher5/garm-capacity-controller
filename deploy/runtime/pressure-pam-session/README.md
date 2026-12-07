# Debian OpenSSH pressure PAM session adapter (inert source)

This is a parser and PAM entry point only. It creates no issuer reservation,
launch, credential, descriptor handoff, listener, or pressure grant. Do not
add it to PAM or install it. The matched pressure account still receives
`PAM_SESSION_ERR`: there is no protected broker connected. A proposed shared
or global PAM stack is not supported. The module skips any other PAM service
before looking up the account or auth record. The dedicated private service
would take exactly a previously reviewed account and its public Ed25519 SPKI
SHA-256 pin from root-protected stack configuration, not from a login request.

## Provenance and exact parsing scope

Reviewed downstream source family: Debian trixie OpenSSH
[`1:10.0p1-7+deb13u4`](https://sources.debian.org/src/openssh/1%3A10.0p1-7%2Bdeb13u4/).
[`auth2_update_session_info`](https://sources.debian.org/src/openssh/1%3A10.0p1-7%2Bdeb13u4/auth2.c/)
records the successful method and formats the public key in SSH wire form.
[`do_pam_session`](https://sources.debian.org/src/openssh/1%3A10.0p1-7%2Bdeb13u4/auth-pam.c/)
refreshes PAM's own handle value immediately before `pam_open_session`, and
[`sshd-session.c`](https://sources.debian.org/src/openssh/1%3A10.0p1-7%2Bdeb13u4/sshd-session.c/)
calls it after authentication and before the post-auth privilege separation
fork. The entry point reads only that handle via `pam_getenv`. It does not
read a process environment or OpenSSH's separate `ExposeAuthInfo` temporary
file. This observation has no authority when detached from a protected pinned
OpenSSH/PAM service and daemon launch.

Only one canonical `publickey ssh-ed25519 <base64> LF` record is accepted.
The raw key blob must match the fixed binary schema from
[RFC 8709](https://www.rfc-editor.org/rfc/rfc8709.html#section-4); hash only
canonical DER SPKI using [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html#section-4)
(no algorithm parameters), not SSH's wire fingerprint. Certificates, additional
methods/records, comments, alternate encodings, invalid lengths, and unknown
algorithms are deliberately refused. The parser is not a public-key verifier:
OpenSSH must already have validated the signature; the configured pin is for
one independently reviewed raw key.

`sh test.sh` checks synthetic parser fixtures and touches no installed
credentials or services. `sh test.sh --native` additionally links the module
against the environment's Linux-PAM/crypto development libraries in a temporary
directory. Neither runs PAM nor opens SSH. Exact downstream binary, library
and complete service stack qualification is separate from passing those checks.

## Still required before any actual handoff

A root-protected broker must bind a completed issuer invocation to the actual
live privileged sshd-session process, exact reviewed daemon and PAM service/
module, then verify the fixed pressure entry point belongs to that exact
post-auth process lineage and isolated role. Hold kernel process identity and
consume the scoped handoff atomically once; reject ambiguous lineage, stale
issuers, replacement, descriptor claims or release after withdrawal. Existing
held procfs/Incus continuity pieces do not establish these missing facts.
PAM session failure is not a reliable process-stop signal: downstream sshd
restricts the session and may continue to fork. The pressure entry point must
independently refuse without the actual broker grant.

Authentication is separate from command selection. With stock OpenSSH
`ForceCommand`, the account entry gets the replacement command, not the
original channel token without relying on environment. A future stock
profile could instead use a pinned dedicated non-interpreting account entry
that accepts only the exact channel argument and empty stdin, with no
conflicting replacement and independent proof that rc, interactive, startup,
and subsystem paths cannot supply that same argv. If that is not enforceable,
use a reviewed internal OpenSSH handoff. Neither a token nor any environment
field can create a grant. No sshd or PAM configuration is changed here.

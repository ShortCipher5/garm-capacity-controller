# Offline OpenPGP signature adapter: contract and current blocker

Status: **no adapter ships; the verified-input live path stays blocked.** This
document records the exact missing input for the `SignatureVerifier` contract
in `debian_suite_evidence.py`. It is not a stub, and nothing here claims
cryptographic verification. Do not substitute the system clock, a policy
date, a default keyring, parsed diagnostic text, or an unreviewed binary to
unblock it.

## Required contract (unchanged)

The adapter is one independently approved executable invoked as a bounded
process — fixed absolute path, no shell or PATH lookup, no network, no
ambient keyrings, agent, environment or configuration, private bounded
stdin/stdout/stderr handles, an explicit timeout and fail-closed cleanup. One
call receives exactly:

- the exact signed InRelease bytes and the exact independently reviewed
  keyring bytes (already byte-pinned by the reviewed lock and evidence
  producer — never a default or host keyring such as
  `/usr/share/keyrings/debian-archive-*.gpg`);
- `SignatureWindow(reference_time, not_before, not_after)`: certificate and
  signature validity must be evaluated **at the explicit reference time**,
  and the signature creation time must lie inside the inclusive
  `[not_before, not_after]` interval.

It returns the exact authenticated cleartext and the full **primary**
fingerprints of the actual verified signers (signing-subkey bindings and
revocation honored), through a machine-readable channel whose semantics were
validated on the exact installed version — never expected signers, user IDs,
or parsed human diagnostics. Bad signatures, wrong keys, expiry or
revocation at the reference time, creation outside the window, missing or
ambiguous signer evidence, timeouts and malformed output must all refuse.

The adapter must not blur the existing suite policies: a stable Release
without `Valid-Until` is bounded only by the independently reviewed snapshot
age (`max_snapshot_age`), while a rolling suite whose explicit expiry has
passed at the reference time stays refused. Those bounds arrive through the
window; the adapter adds no freshness policy of its own.

## Probed environment (2026-12-03, Debian 12 bookworm)

- `sqv`: **not installed** (`dpkg-query: no packages found matching sqv`).
  The bookworm candidate is `1.1.0-1+b5` — older than the 1.3.0 already
  rejected in DEBIAN-SUITE-EVIDENCE.md, and explicit certificate-validity
  reference time (`--time`) is only documented from sqv 1.5.0.
- `gpgv` 2.2.40-1.1+deb12u2: **no reference-time or creation-window
  options** (`gpgv --help` lists only `--ignore-time-conflict`, which
  *relaxes* timestamp conflicts — the wrong direction). Key validity is
  evaluated at the system clock, which the contract forbids substituting
  for the reference time. Its `--status-fd` `VALIDSIG` channel does expose
  the primary fingerprint, but without time control it cannot satisfy the
  contract.
- `gpg` 2.2.40-1.1+deb12u2: `--faked-system-time` is a debugging facility
  on the full frontend, which also consults ambient configuration and
  trust state unless isolated. Faking the global clock is exactly the
  silent system-clock substitution this contract rejects.
- Fetching a newer verifier is not an option here: no unreviewed source,
  no network acquisition, no implicit trust.

## The exact missing input

1. **Executable/version**: `sqv` **>= 1.5.0** (the first series documenting
   `--time`), independently approved and pinned by absolute path and exact
   version — or an equivalently reviewed verifier with the same semantics.
2. **Reference-time capability**: explicit certificate-validity reference
   time (`--time`) plus signature-creation bounds (`--not-before` /
   `--not-after`), applied to the exact supplied bytes and keyring, with
   primary-fingerprint output semantics validated on that exact version
   including signing-subkey to primary mapping.
3. **Keyring requirements**: the binary OpenPGP keyring must come only from
   the caller as exact reviewed bytes (already pinned by the lock); no
   default, ambient, or host keyring, and no keyserver or network lookup.

Until that input exists, `select_bridge_dependency_input` keeps refusing
(`verifier` is mandatory) and no verified bridge document can be produced.
The next engineering step after it exists: a small adapter module plus one
positive and focused refusal fixtures signed with a synthetic key, run only
against the pinned executable.
